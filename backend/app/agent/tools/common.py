from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.budgets import AgentBudgetTracker
from backend.app.agent.contract import CompletionContract
from backend.app.agent.policy import check_tool_allowed_for_job
from backend.app.agent.state import InvestigationMemory, save_investigation_state
from backend.app.agent.tools.schemas import ToolEnvelope, ToolErrorDetail
from backend.app.backup.store import BackupStore
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json, canonical_sha256
from backend.app.core.ids import new_ulid
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.core.sse import SSEHub
from backend.app.core.time import utc_now_iso
from backend.app.db.session import db_transaction, readonly_session


@dataclass
class AgentToolContext:
    """Runtime dependencies passed via RunContext.deps into every registered tool."""

    session_factory: sessionmaker[Session]
    backup_store: BackupStore
    incident_id: str
    investigation_id: str
    job_id: str
    job_type: str
    budget: AgentBudgetTracker
    contract: CompletionContract
    memory: InvestigationMemory
    sse_hub: SSEHub | None = None
    actor: str = "agent"
    quarantine_root: Path | None = None
    authorized_approval_id: str | None = None


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Registered tool definition mapping permission class, schema, and implementation."""

    name: str
    permission_class: str  # "R0" | "W1" | "P2" | "X3"
    input_model: type[BaseModel]
    handler: Callable[[AgentToolContext, Session, Any], ToolEnvelope]
    timeout_s: float = 10.0
    deduplicate: bool = True


def _persist_tool_step(
    ctx: AgentToolContext,
    *,
    step: int,
    tool_name: str,
    args_obj: dict[str, Any],
    args_valid: bool,
    policy_decision: str,
    policy_reason: str | None,
    status: str,
    error_code: str | None,
    envelope: ToolEnvelope,
    duration_ms: int,
) -> None:
    env_dict = envelope.model_dump()
    res_json = canonical_json(env_dict)
    res_sha = canonical_sha256(env_dict)
    # Concise sanitized operational summary (never raw LLM private reasoning)
    thought_sum = sanitize_untrusted_text(
        f"{tool_name}: ok={envelope.ok}" + (f" ({envelope.error.code})" if envelope.error else ""),
        max_len=200,
    ).text
    with db_transaction(ctx.session_factory) as session:
        session.execute(
            text(
                """
                INSERT INTO agent_tool_calls (
                  id, investigation_id, step, tool_name, args_json, args_valid,
                  policy_decision, policy_reason, status, error_code,
                  result_json, result_sha256, thought_summary, duration_ms, created_at
                )
                VALUES (
                  :id, :inv_id, :step, :tname, :args_j, :av,
                  :pdec, :preas, :st, :ecode,
                  :rj, :rsha, :tsum, :dur, :now
                )
                """
            ),
            {
                "id": new_ulid(),
                "inv_id": ctx.investigation_id,
                "step": step,
                "tname": tool_name,
                "args_j": canonical_json(args_obj),
                "av": 1 if args_valid else 0,
                "pdec": policy_decision,
                "preas": policy_reason,
                "st": status,
                "ecode": error_code,
                "rj": res_json,
                "rsha": res_sha,
                "tsum": thought_sum,
                "dur": duration_ms,
                "now": utc_now_iso(),
            },
        )
        if policy_decision == "denied":
            append_audit_entry(
                session,
                actor=ctx.actor,
                actor_type="agent",
                action="agent.policy_denied",
                target_type="incident",
                target_id=ctx.incident_id,
                details={
                    "investigation_id": ctx.investigation_id,
                    "tool_name": tool_name,
                    "error_code": error_code,
                    "reason": policy_reason,
                },
            )
        if tool_name not in ctx.memory.tools_used:
            ctx.memory.tools_used.append(tool_name)
        for eid in envelope.evidence_ids:
            if eid not in ctx.memory.evidence_ids:
                ctx.memory.evidence_ids.append(eid)
        ctx.memory.budget_used = ctx.budget.remaining_snapshot()
        ctx.memory.contract = ctx.contract.evaluate()
        save_investigation_state(
            session,
            investigation_id=ctx.investigation_id,
            memory=ctx.memory,
            steps_used=ctx.budget.steps_used,
            tokens_in=ctx.budget.tokens_in,
            tokens_out=ctx.budget.tokens_out,
        )

    if ctx.sse_hub is not None:
        ctx.sse_hub.publish(
            "agent.step",
            {
                "investigation_id": ctx.investigation_id,
                "step": step,
                "tool_name": tool_name,
                "status": status,
                "policy_decision": policy_decision,
            },
        )


def execute_tool_spec(
    ctx: AgentToolContext,
    spec: ToolSpec,
    raw_args: dict[str, Any],
) -> ToolEnvelope:
    """Validate, authorize, budget-check, execute, and persist one tool invocation."""
    t0 = time.perf_counter()

    # 1. Job-type policy allowlist
    allow_verdict = check_tool_allowed_for_job(spec.name, ctx.job_type)
    if not allow_verdict.allowed:
        step = ctx.budget.record_tool_call(spec.name, canonical_sha256(raw_args), deduplicate=False)
        env = ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_POLICY_DENIED",
                message=allow_verdict.reason or "Tool denied by policy.",
            ),
        )
        dur = int((time.perf_counter() - t0) * 1000)
        _persist_tool_step(
            ctx,
            step=step,
            tool_name=spec.name,
            args_obj=raw_args,
            args_valid=True,
            policy_decision="denied",
            policy_reason=allow_verdict.reason,
            status="denied",
            error_code="E_POLICY_DENIED",
            envelope=env,
            duration_ms=dur,
        )
        return env

    # 2. Strict Pydantic schema validation
    try:
        parsed = spec.input_model.model_validate(raw_args)
    except ValidationError as exc:
        ctx.budget.record_invalid_arg()
        step = ctx.budget.record_tool_call(spec.name, canonical_sha256(raw_args), deduplicate=False)
        msg = json.dumps(exc.errors()[:3], default=str)[:300]
        env = ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_VALIDATION", message=f"Invalid arguments: {msg}"),
        )
        dur = int((time.perf_counter() - t0) * 1000)
        _persist_tool_step(
            ctx,
            step=step,
            tool_name=spec.name,
            args_obj=raw_args,
            args_valid=False,
            policy_decision="allowed",
            policy_reason=None,
            status="error",
            error_code="E_VALIDATION",
            envelope=env,
            duration_ms=dur,
        )
        return env

    canonical_args = parsed.model_dump()
    args_sha = canonical_sha256(canonical_args)

    # 3. Budgets & identical-argument dedupe
    ok_budget, err_code, err_msg = ctx.budget.check_tool_call(spec.name, args_sha)
    if not ok_budget:
        step = ctx.budget.record_tool_call(spec.name, args_sha, deduplicate=False)
        code_typed: Any = err_code or "E_BUDGET"
        env = ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code=code_typed, message=err_msg or "Budget exhausted."),
        )
        dur = int((time.perf_counter() - t0) * 1000)
        _persist_tool_step(
            ctx,
            step=step,
            tool_name=spec.name,
            args_obj=canonical_args,
            args_valid=True,
            policy_decision="denied" if code_typed == "E_PRECONDITION" else "allowed",
            policy_reason=err_msg,
            status="denied" if code_typed == "E_PRECONDITION" else "error",
            error_code=code_typed,
            envelope=env,
            duration_ms=dur,
        )
        return env

    step = ctx.budget.record_tool_call(spec.name, args_sha, deduplicate=spec.deduplicate)

    # 4. Execute inside strict RO session (R0), multi-tx handler (X3), or TX session (W1/P2)
    try:
        if spec.permission_class == "R0":
            with readonly_session(ctx.session_factory) as session:
                env = spec.handler(ctx, session, parsed)
        elif spec.permission_class == "X3":
            with readonly_session(ctx.session_factory) as session:
                env = spec.handler(ctx, session, parsed)
        else:
            with db_transaction(ctx.session_factory) as session:
                env = spec.handler(ctx, session, parsed)
    except Exception as exc:
        env = ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_INTERNAL", message=str(exc)[:300]),
        )

    dur = int((time.perf_counter() - t0) * 1000)
    if env.ok:
        pdec = "allowed"
        preas = None
        st = "ok"
        ecode = None
    else:
        ecode = env.error.code if env.error else "E_INTERNAL"
        pdec = "denied" if ecode == "E_POLICY_DENIED" else "allowed"
        preas = env.error.message if (env.error and pdec == "denied") else None
        st = "denied" if pdec == "denied" else ("timeout" if ecode == "E_TIMEOUT" else "error")

    _persist_tool_step(
        ctx,
        step=step,
        tool_name=spec.name,
        args_obj=canonical_args,
        args_valid=True,
        policy_decision=pdec,
        policy_reason=preas,
        status=st,
        error_code=ecode,
        envelope=env,
        duration_ms=dur,
    )
    return env

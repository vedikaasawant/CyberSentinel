from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic_ai import Agent
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import Model
from pydantic_ai.usage import UsageLimits
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.baseline import run_baseline_investigation
from backend.app.agent.budgets import AgentBudgetTracker, query_daily_tokens_used
from backend.app.agent.contract import CompletionContract
from backend.app.agent.llm.base import (
    LLMProviderConfigError,
    classify_provider_error,
)
from backend.app.agent.llm.circuit import LLMCircuitBreaker
from backend.app.agent.llm.gemini import build_gemini_model, resolve_gemini_model_name
from backend.app.agent.state import (
    InvestigationMemory,
    build_case_file_summary,
    save_investigation_state,
)
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.registry import build_investigation_pydantic_tools
from backend.app.agent.tools.schemas import AgentFinalSummary
from backend.app.backup.store import BackupStore
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.core.sse import SSEHub
from backend.app.core.time import utc_now_iso
from backend.app.db.session import db_transaction
from backend.app.incidents.evidence import collect_and_persist_incident_evidence
from backend.app.incidents.manager import transition_incident_status
from backend.app.settings import Settings

_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"


@dataclass(frozen=True, slots=True)
class AgentRunOutcome:
    """Result of an autonomous M5 agent investigation or its degraded/budget fallback."""

    investigation_id: str
    incident_id: str
    status: str  # "completed" | "degraded" | "budget_exhausted"
    analysis_mode: str  # "agent" | "baseline" | "mixed"
    provider: str
    model: str
    steps_used: int
    tokens_in: int | None
    tokens_out: int | None
    model_requests: int
    classification: str | None
    final_severity: str | None
    incident_status: str
    recommendation_id: str | None
    approval_id: str | None
    fallback_used: bool
    termination_reason: str


def _load_prompt_text(filename: str) -> str:
    return (_PROMPTS_DIR / filename).read_text(encoding="utf-8")


def _record_llm_call(
    session_factory: sessionmaker[Session],
    *,
    investigation_id: str,
    provider: str,
    model: str,
    tokens_in: int | None,
    tokens_out: int | None,
    latency_ms: int,
    outcome: str,
    prompt_text: str,
) -> None:
    prompt_sha = sha256_bytes(prompt_text.encode("utf-8"))
    excerpt = sanitize_untrusted_text(prompt_text, max_len=4000).text
    with db_transaction(session_factory) as session:
        session.execute(
            text(
                """
                INSERT INTO llm_calls (
                  investigation_id, provider, model, tokens_in, tokens_out,
                  latency_ms, outcome, prompt_sha256, prompt_excerpt, created_at
                )
                VALUES (
                  :inv_id, :prov, :mod, :tin, :tout,
                  :lat, :out, :psha, :pex, :now
                )
                """
            ),
            {
                "inv_id": investigation_id,
                "prov": provider,
                "mod": model,
                "tin": tokens_in,
                "tout": tokens_out,
                "lat": latency_ms,
                "out": outcome,
                "psha": prompt_sha,
                "pex": excerpt,
                "now": utc_now_iso(),
            },
        )


def _apply_degraded_or_budget_fallback(
    session_factory: sessionmaker[Session],
    backup_store: BackupStore,
    *,
    incident_id: str,
    investigation_id: str,
    job_id: str,
    target_inv_status: str,  # "degraded" | "budget_exhausted"
    had_agent_steps: bool,
    termination_reason: str,
    sse_hub: SSEHub | None = None,
) -> AgentRunOutcome:
    """Finish unfinished investigation deterministically using the baseline responder."""
    baseline_res = run_baseline_investigation(
        session_factory,
        backup_store,
        incident_id=incident_id,
        job_id=job_id,
        sse_hub=sse_hub,
    )
    applied_mode = "mixed" if had_agent_steps else "baseline"
    ended_at = utc_now_iso()
    with db_transaction(session_factory) as session:
        session.execute(
            text("UPDATE incidents SET analysis_mode = :m WHERE id = :iid"),
            {"m": applied_mode, "iid": incident_id},
        )
        session.execute(
            text(
                """
                UPDATE agent_investigations
                SET status = :st,
                    termination_reason = :tr,
                    ended_at = :now
                WHERE id = :id
                """
            ),
            {
                "st": target_inv_status,
                "tr": termination_reason,
                "now": ended_at,
                "id": investigation_id,
            },
        )
        inv_meta = session.execute(
            text(
                "SELECT provider, model, steps_used, tokens_in, tokens_out "
                "FROM agent_investigations WHERE id = :id"
            ),
            {"id": investigation_id},
        ).first()

    if sse_hub is not None:
        sse_hub.publish(
            "agent.status",
            {
                "investigation_id": investigation_id,
                "status": target_inv_status,
                "steps_used": int(inv_meta[2]) if inv_meta else 0,
                "tokens_in": int(inv_meta[3]) if inv_meta else 0,
            },
        )
        sse_hub.publish(
            "incident.updated",
            {
                "incident_id": incident_id,
                "status": baseline_res.incident_status,
                "severity": baseline_res.final_severity,
                "analysis_mode": applied_mode,
            },
        )

    return AgentRunOutcome(
        investigation_id=investigation_id,
        incident_id=incident_id,
        status=target_inv_status,
        analysis_mode=applied_mode,
        provider=str(inv_meta[0]) if (inv_meta and inv_meta[0]) else "baseline",
        model=str(inv_meta[1]) if (inv_meta and inv_meta[1]) else "deterministic",
        steps_used=int(inv_meta[2]) if inv_meta else 0,
        tokens_in=int(inv_meta[3]) if (inv_meta and inv_meta[3] is not None) else None,
        tokens_out=int(inv_meta[4]) if (inv_meta and inv_meta[4] is not None) else None,
        model_requests=0,
        classification=baseline_res.classification,
        final_severity=baseline_res.final_severity,
        incident_status=baseline_res.incident_status,
        recommendation_id=baseline_res.recommendation_id,
        approval_id=baseline_res.approval_id,
        fallback_used=True,
        termination_reason=termination_reason,
    )


async def run_agent_investigation_async(
    session_factory: sessionmaker[Session],
    backup_store: BackupStore,
    *,
    incident_id: str,
    settings: Settings,
    job_id: str | None = None,
    job_type: str = "investigate",
    sse_hub: SSEHub | None = None,
    circuit_breaker: LLMCircuitBreaker | None = None,
    model_override: Model | str | None = None,
    retry_backoff_s: tuple[float, ...] = (1.0, 4.0),
) -> AgentRunOutcome:
    """Execute bounded Pydantic AI investigation with deterministic fallback & policy checks."""
    circuit = circuit_breaker or LLMCircuitBreaker(
        failure_threshold=settings.circuit_failure_threshold,
        open_seconds=settings.circuit_open_seconds,
    )
    started_at = utc_now_iso()
    inv_id = new_ulid()
    provider_label = "fake" if model_override is not None else settings.llm_provider
    model_label = (
        getattr(model_override, "model_name", "fake-override")
        if model_override is not None
        else (settings.llm_model.strip() or "unconfigured")
    )

    with db_transaction(session_factory) as session:
        if job_id is None:
            job_id = new_ulid()
            session.execute(
                text(
                    """
                    INSERT INTO agent_jobs (
                      id, incident_id, job_type, status, idempotency_key,
                      attempts, max_attempts, lease_until, run_after,
                      payload_json, last_error, created_at, updated_at
                    )
                    VALUES (
                      :jid, :iid, :jt, 'running', :ik,
                      1, 3, NULL, :now, '{}', NULL, :now, :now
                    )
                    """
                ),
                {
                    "jid": job_id,
                    "iid": incident_id,
                    "jt": job_type,
                    "ik": f"manual-agent:{inv_id}",
                    "now": started_at,
                },
            )

        collected = collect_and_persist_incident_evidence(session, incident_id)
        case_file = build_case_file_summary(session, incident_id)
        daily_used = query_daily_tokens_used(session)
        _, cur_sev = transition_incident_status(
            session, incident_id=incident_id, target_status="investigating"
        )
        session.execute(
            text("UPDATE incidents SET analysis_mode = 'agent' WHERE id = :iid"),
            {"iid": incident_id},
        )
        memory = InvestigationMemory(
            evidence_ids=list(collected["evidence_ids"]),
        )
        session.execute(
            text(
                """
                INSERT INTO agent_investigations (
                  id, incident_id, job_id, mode, status, provider, model,
                  state_json, steps_used, tokens_in, tokens_out,
                  termination_reason, started_at, ended_at
                )
                VALUES (
                  :id, :iid, :jid, 'agent', 'running', :prov, :mod,
                  :sj, 0, 0, 0, NULL, :now, NULL
                )
                """
            ),
            {
                "id": inv_id,
                "iid": incident_id,
                "jid": job_id,
                "prov": provider_label,
                "mod": model_label,
                "sj": canonical_json(memory.to_dict()),
                "now": started_at,
            },
        )

    if sse_hub is not None:
        sse_hub.publish(
            "agent.status",
            {"investigation_id": inv_id, "status": "running", "steps_used": 0, "tokens_in": 0},
        )
        sse_hub.publish(
            "incident.updated",
            {
                "incident_id": incident_id,
                "status": "investigating",
                "severity": cur_sev,
                "analysis_mode": "agent",
            },
        )

    # Pre-run daily token budget check
    if daily_used >= settings.daily_token_budget:
        return _apply_degraded_or_budget_fallback(
            session_factory,
            backup_store,
            incident_id=incident_id,
            investigation_id=inv_id,
            job_id=job_id,
            target_inv_status="budget_exhausted",
            had_agent_steps=False,
            termination_reason=f"daily_token_budget_exceeded:{daily_used}/{settings.daily_token_budget}",
            sse_hub=sse_hub,
        )

    # Pre-run circuit breaker check
    if circuit.is_open():
        return _apply_degraded_or_budget_fallback(
            session_factory,
            backup_store,
            incident_id=incident_id,
            investigation_id=inv_id,
            job_id=job_id,
            target_inv_status="degraded",
            had_agent_steps=False,
            termination_reason="circuit_open_degraded_fallback",
            sse_hub=sse_hub,
        )

    # Build configured model
    try:
        if model_override is not None:
            active_model: Any = model_override
        elif settings.llm_provider == "gemini":
            model_label = resolve_gemini_model_name(settings)
            active_model = build_gemini_model(settings)
        else:
            raise LLMProviderConfigError(
                f"Unsupported provider '{settings.llm_provider}' for agent run."
            )
    except LLMProviderConfigError as exc:
        circuit.record_failure(
            "auth_error",
            provider=provider_label,
            immediate_open=True,
            session_factory=session_factory,
            sse_hub=sse_hub,
        )
        return _apply_degraded_or_budget_fallback(
            session_factory,
            backup_store,
            incident_id=incident_id,
            investigation_id=inv_id,
            job_id=job_id,
            target_inv_status="degraded",
            had_agent_steps=False,
            termination_reason=f"provider_config_error:{exc}",
            sse_hub=sse_hub,
        )

    system_prompt = _load_prompt_text("system.md")
    case_template = _load_prompt_text("case_file.md")
    prompt_text = (
        case_template.replace("{{incident_id}}", incident_id)
        .replace("{{category}}", case_file["incident"]["category"])
        .replace("{{rule_severity}}", case_file["incident"]["rule_severity"])
        .replace("{{case_file_json}}", canonical_json(case_file))
    )

    budget = AgentBudgetTracker(
        max_steps=settings.agent_max_steps,
        max_seconds=settings.agent_max_seconds,
        max_tokens_in=settings.agent_max_tokens_in,
        max_tokens_out=settings.agent_max_tokens_out,
        daily_token_budget=settings.daily_token_budget,
        daily_tokens_baseline=daily_used,
    )
    contract = CompletionContract(
        available_snapshots_count=int(case_file.get("complete_snapshots_available", 0))
    )
    tool_ctx = AgentToolContext(
        session_factory=session_factory,
        backup_store=backup_store,
        incident_id=incident_id,
        investigation_id=inv_id,
        job_id=job_id,
        job_type=job_type,
        budget=budget,
        contract=contract,
        memory=memory,
        sse_hub=sse_hub,
    )

    agent = Agent(
        active_model,
        deps_type=AgentToolContext,
        output_type=AgentFinalSummary,
        tools=build_investigation_pydantic_tools(),
        instructions=system_prompt,
        retries=2,
        defer_model_check=True,
    )
    limits = UsageLimits(
        request_limit=max(2, settings.agent_max_steps + 2),
        input_tokens_limit=settings.agent_max_tokens_in,
        output_tokens_limit=settings.agent_max_tokens_out,
    )

    max_attempts = 1 + len(retry_backoff_s)
    last_exc: Exception | None = None
    last_outcome: str = "server_error"
    run_result = None

    for attempt in range(max_attempts):
        if attempt > 0:
            # New agent.run starts cleanly; avoid carrying over failed-attempt step caps.
            budget.reset_for_retry()
        t_call0 = time.perf_counter()
        try:
            run_result = await asyncio.wait_for(
                agent.run(prompt_text, deps=tool_ctx, usage_limits=limits),
                timeout=max(1.0, float(settings.agent_max_seconds)),
            )
            lat_ms = int((time.perf_counter() - t_call0) * 1000)
            usage = run_result.usage
            t_in = int(usage.input_tokens) if usage.input_tokens is not None else None
            t_out = int(usage.output_tokens) if usage.output_tokens is not None else None
            budget.add_usage(t_in, t_out)
            _record_llm_call(
                session_factory,
                investigation_id=inv_id,
                provider=provider_label,
                model=model_label,
                tokens_in=t_in,
                tokens_out=t_out,
                latency_ms=lat_ms,
                outcome="ok",
                prompt_text=prompt_text,
            )
            circuit.record_success(
                provider=provider_label, session_factory=session_factory, sse_hub=sse_hub
            )
            break
        except UsageLimitExceeded as exc:
            lat_ms = int((time.perf_counter() - t_call0) * 1000)
            _record_llm_call(
                session_factory,
                investigation_id=inv_id,
                provider=provider_label,
                model=model_label,
                tokens_in=None,
                tokens_out=None,
                latency_ms=lat_ms,
                outcome="ok",
                prompt_text=prompt_text,
            )
            return _apply_degraded_or_budget_fallback(
                session_factory,
                backup_store,
                incident_id=incident_id,
                investigation_id=inv_id,
                job_id=job_id,
                target_inv_status="budget_exhausted",
                had_agent_steps=budget.steps_used > 0,
                termination_reason=f"usage_limit_exceeded:{str(exc)[:180]}",
                sse_hub=sse_hub,
            )
        except Exception as exc:
            lat_ms = int((time.perf_counter() - t_call0) * 1000)
            last_exc = exc
            last_outcome = classify_provider_error(exc)
            _record_llm_call(
                session_factory,
                investigation_id=inv_id,
                provider=provider_label,
                model=model_label,
                tokens_in=None,
                tokens_out=None,
                latency_ms=lat_ms,
                outcome=last_outcome,
                prompt_text=prompt_text,
            )
            if last_outcome == "auth_error":
                circuit.record_failure(
                    last_outcome,
                    provider=provider_label,
                    immediate_open=True,
                    session_factory=session_factory,
                    sse_hub=sse_hub,
                )
                break
            if last_outcome in ("timeout", "rate_limited", "server_error") and attempt < len(
                retry_backoff_s
            ):
                delay = retry_backoff_s[attempt]
                if delay > 0:
                    await asyncio.sleep(delay)
                continue
            circuit.record_failure(
                last_outcome,
                provider=provider_label,
                immediate_open=False,
                session_factory=session_factory,
                sse_hub=sse_hub,
            )
            break

    if run_result is None:
        return _apply_degraded_or_budget_fallback(
            session_factory,
            backup_store,
            incident_id=incident_id,
            investigation_id=inv_id,
            job_id=job_id,
            target_inv_status="degraded",
            had_agent_steps=budget.steps_used > 0,
            termination_reason=f"llm_failure:{last_outcome}:{str(last_exc)[:140]}",
            sse_hub=sse_hub,
        )

    # Check whether completion contract satisfied (finalize_incident or escalate_to_human called)
    if not (contract.finalized or contract.escalated_to_human):
        return _apply_degraded_or_budget_fallback(
            session_factory,
            backup_store,
            incident_id=incident_id,
            investigation_id=inv_id,
            job_id=job_id,
            target_inv_status="degraded",
            had_agent_steps=budget.steps_used > 0,
            termination_reason="agent_returned_without_finalizing_contract",
            sse_hub=sse_hub,
        )

    ended_at = utc_now_iso()
    final_output: AgentFinalSummary = run_result.output
    usage = run_result.usage
    t_in_total = int(usage.input_tokens) if usage.input_tokens is not None else None
    t_out_total = int(usage.output_tokens) if usage.output_tokens is not None else None
    mod_reqs = int(getattr(usage, "requests", 1) or 1)

    with db_transaction(session_factory) as session:
        if not memory.summary:
            memory.summary = sanitize_untrusted_text(final_output.summary, max_len=1000).text
        save_investigation_state(
            session,
            investigation_id=inv_id,
            memory=memory,
            steps_used=budget.steps_used,
            tokens_in=t_in_total or budget.tokens_in,
            tokens_out=t_out_total or budget.tokens_out,
        )
        session.execute(
            text(
                """
                UPDATE agent_investigations
                SET status = 'completed',
                    steps_used = :steps,
                    tokens_in = COALESCE(:tin, tokens_in),
                    tokens_out = COALESCE(:tout, tokens_out),
                    termination_reason = 'completed_contract_satisfied',
                    ended_at = :now
                WHERE id = :id
                """
            ),
            {
                "steps": budget.steps_used,
                "tin": t_in_total,
                "tout": t_out_total,
                "now": ended_at,
                "id": inv_id,
            },
        )
        inc_row = session.execute(
            text(
                "SELECT category, COALESCE(final_severity, rule_severity), status "
                "FROM incidents WHERE id = :iid"
            ),
            {"iid": incident_id},
        ).first()
        append_audit_entry(
            session,
            actor="agent",
            actor_type="agent",
            action="investigation.agent_completed",
            target_type="incident",
            target_id=incident_id,
            details={
                "investigation_id": inv_id,
                "provider": provider_label,
                "model": model_label,
                "steps_used": budget.steps_used,
                "tokens_in": t_in_total,
                "tokens_out": t_out_total,
                "recommendation_id": memory.recommendation_id,
            },
        )

    final_cat = str(inc_row[0]) if inc_row else final_output.classification
    final_sev = str(inc_row[1]) if inc_row else final_output.severity
    final_inc_status = str(inc_row[2]) if inc_row else "needs_human"

    if sse_hub is not None:
        sse_hub.publish(
            "agent.status",
            {
                "investigation_id": inv_id,
                "status": "completed",
                "steps_used": budget.steps_used,
                "tokens_in": t_in_total or 0,
            },
        )
        sse_hub.publish(
            "incident.updated",
            {
                "incident_id": incident_id,
                "status": final_inc_status,
                "severity": final_sev,
                "analysis_mode": "agent",
            },
        )

    return AgentRunOutcome(
        investigation_id=inv_id,
        incident_id=incident_id,
        status="completed",
        analysis_mode="agent",
        provider=provider_label,
        model=model_label,
        steps_used=budget.steps_used,
        tokens_in=t_in_total,
        tokens_out=t_out_total,
        model_requests=mod_reqs,
        classification=final_cat,
        final_severity=final_sev,
        incident_status=final_inc_status,
        recommendation_id=memory.recommendation_id,
        approval_id=memory.approval_id,
        fallback_used=False,
        termination_reason="completed_contract_satisfied",
    )


def run_agent_investigation(
    session_factory: sessionmaker[Session],
    backup_store: BackupStore,
    *,
    incident_id: str,
    settings: Settings,
    job_id: str | None = None,
    job_type: str = "investigate",
    sse_hub: SSEHub | None = None,
    circuit_breaker: LLMCircuitBreaker | None = None,
    model_override: Model | str | None = None,
    retry_backoff_s: tuple[float, ...] = (1.0, 4.0),
) -> AgentRunOutcome:
    """Synchronous entry point wrapping run_agent_investigation_async safely."""
    coro = run_agent_investigation_async(
        session_factory,
        backup_store,
        incident_id=incident_id,
        settings=settings,
        job_id=job_id,
        job_type=job_type,
        sse_hub=sse_hub,
        circuit_breaker=circuit_breaker,
        model_override=model_override,
        retry_backoff_s=retry_backoff_s,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(asyncio.run, coro).result()

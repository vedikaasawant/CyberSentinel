from __future__ import annotations

import asyncio

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.baseline import BaselineInvestigationResult, run_baseline_investigation
from backend.app.agent.budgets import AgentBudgetTracker
from backend.app.agent.contract import CompletionContract
from backend.app.agent.llm.circuit import LLMCircuitBreaker
from backend.app.agent.queue import (
    LeasedJob,
    complete_job,
    fail_job,
    lease_next_job,
    mark_job_running,
)
from backend.app.agent.runtime import AgentRunOutcome, run_agent_investigation
from backend.app.agent.state import InvestigationMemory
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.registry import dispatch_tool_call
from backend.app.approvals.service import (
    execute_approved_action,
    handle_rejected_proposal_resume,
)
from backend.app.backup.store import BackupStore
from backend.app.core.sse import SSEHub
from backend.app.settings import Settings


def process_leased_job(
    session_factory: sessionmaker[Session],
    backup_store: BackupStore,
    *,
    job: LeasedJob,
    settings: Settings,
    sse_hub: SSEHub | None = None,
    circuit_breaker: LLMCircuitBreaker | None = None,
) -> BaselineInvestigationResult | AgentRunOutcome | None:
    """Execute one leased investigation job via M5 agent or M4 deterministic baseline."""
    mark_job_running(session_factory, job.id)
    if sse_hub is not None:
        sse_hub.publish(
            "agent.job",
            {"job_id": job.id, "incident_id": job.incident_id, "status": "running"},
        )

    try:
        if job.job_type in ("investigate", "reinvestigate"):
            mode = str(job.payload.get("mode") or settings.analysis_mode).lower()
            use_agent = mode == "agent" or (mode == "auto" and settings.gemini_configured)
            if use_agent:
                result: BaselineInvestigationResult | AgentRunOutcome = run_agent_investigation(
                    session_factory,
                    backup_store,
                    incident_id=job.incident_id,
                    settings=settings,
                    job_id=job.id,
                    job_type=job.job_type,
                    sse_hub=sse_hub,
                    circuit_breaker=circuit_breaker,
                )
            else:
                result = run_baseline_investigation(
                    session_factory,
                    backup_store,
                    incident_id=job.incident_id,
                    job_id=job.id,
                    sse_hub=sse_hub,
                )
        elif job.job_type == "resume_after_approval":
            approval_id = str(job.payload.get("approval_id") or "")
            decision = str(job.payload.get("decision") or "approve")
            if decision == "reject":
                handle_rejected_proposal_resume(
                    session_factory,
                    backup_store,
                    incident_id=job.incident_id,
                    approval_id=approval_id,
                    reason_untrusted=str(job.payload.get("reason_untrusted") or ""),
                    sse_hub=sse_hub,
                )
                result = None
            else:
                q_root = settings.resolved_data_dir / "quarantine"
                with session_factory() as s:
                    inv_row = s.execute(
                        text(
                            "SELECT id FROM agent_investigations "
                            "WHERE incident_id = :iid ORDER BY started_at DESC LIMIT 1"
                        ),
                        {"iid": job.incident_id},
                    ).first()
                    max_step = (
                        int(
                            s.execute(
                                text(
                                    "SELECT COALESCE(MAX(step), 0) FROM agent_tool_calls "
                                    "WHERE investigation_id = :iid"
                                ),
                                {"iid": str(inv_row[0])},
                            ).scalar()
                            or 0
                        )
                        if inv_row is not None
                        else 0
                    )
                if inv_row is not None:
                    r_ctx = AgentToolContext(
                        session_factory=session_factory,
                        backup_store=backup_store,
                        incident_id=job.incident_id,
                        investigation_id=str(inv_row[0]),
                        job_id=job.id,
                        job_type="resume_after_approval",
                        budget=AgentBudgetTracker(total_steps_logged=max_step),
                        contract=CompletionContract(),
                        memory=InvestigationMemory(),
                        sse_hub=sse_hub,
                        actor="local_operator",
                        quarantine_root=q_root,
                        authorized_approval_id=approval_id,
                    )
                    dispatch_tool_call(
                        r_ctx, "execute_approved_action", {"approval_id": approval_id}
                    )
                else:
                    execute_approved_action(
                        session_factory,
                        backup_store,
                        approval_id=approval_id,
                        quarantine_root=q_root,
                        actor="local_operator",
                        sse_hub=sse_hub,
                    )
                result = None
        else:
            raise ValueError(f"Unsupported job_type '{job.job_type}'.")

        complete_job(session_factory, job.id)
        if sse_hub is not None:
            sse_hub.publish(
                "agent.job",
                {"job_id": job.id, "incident_id": job.incident_id, "status": "done"},
            )
        return result
    except Exception as exc:
        new_status = fail_job(session_factory, job.id, error=str(exc))
        if sse_hub is not None:
            sse_hub.publish(
                "agent.job",
                {"job_id": job.id, "incident_id": job.incident_id, "status": new_status},
            )
        return None


def drain_pending_jobs(
    session_factory: sessionmaker[Session],
    backup_store: BackupStore,
    *,
    settings: Settings,
    sse_hub: SSEHub | None = None,
    circuit_breaker: LLMCircuitBreaker | None = None,
    max_jobs: int = 50,
) -> int:
    """Synchronously drain due queued jobs (useful for deterministic tests and CLI)."""
    processed = 0
    while processed < max_jobs:
        job = lease_next_job(session_factory)
        if job is None:
            break
        process_leased_job(
            session_factory,
            backup_store,
            job=job,
            settings=settings,
            sse_hub=sse_hub,
            circuit_breaker=circuit_breaker,
        )
        processed += 1
    return processed


class InvestigationWorker:
    """Background async worker polling SQLite agent_jobs and running agent or baseline."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        backup_store: BackupStore,
        settings: Settings,
        sse_hub: SSEHub | None = None,
        circuit_breaker: LLMCircuitBreaker | None = None,
        poll_interval_s: float = 0.5,
    ) -> None:
        self._session_factory = session_factory
        self._backup_store = backup_store
        self._settings = settings
        self._sse_hub = sse_hub
        self._circuit_breaker = circuit_breaker
        self._poll_interval_s = poll_interval_s
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        """Start the background polling loop if not already running."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        """Signal the worker to stop and await graceful termination."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            did_work = False
            try:
                job = await asyncio.to_thread(lease_next_job, self._session_factory)
                if job is not None:
                    did_work = True
                    await asyncio.to_thread(
                        process_leased_job,
                        self._session_factory,
                        self._backup_store,
                        job=job,
                        settings=self._settings,
                        sse_hub=self._sse_hub,
                        circuit_breaker=self._circuit_breaker,
                    )
            except Exception:
                pass
            if did_work:
                continue
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval_s)
            except TimeoutError:
                continue

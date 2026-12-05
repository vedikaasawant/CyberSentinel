from __future__ import annotations

import asyncio

from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.baseline import BaselineInvestigationResult, run_baseline_investigation
from backend.app.agent.queue import (
    LeasedJob,
    complete_job,
    fail_job,
    lease_next_job,
    mark_job_running,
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
) -> BaselineInvestigationResult | None:
    """Execute one leased investigation job using the deterministic M4 baseline workflow."""
    _ = settings
    mark_job_running(session_factory, job.id)
    if sse_hub is not None:
        sse_hub.publish(
            "agent.job",
            {"job_id": job.id, "incident_id": job.incident_id, "status": "running"},
        )

    try:
        if job.job_type in ("investigate", "reinvestigate"):
            result = run_baseline_investigation(
                session_factory,
                backup_store,
                incident_id=job.incident_id,
                job_id=job.id,
                sse_hub=sse_hub,
            )
        else:
            raise ValueError(f"Unsupported M4 job_type '{job.job_type}'.")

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
        )
        processed += 1
    return processed


class InvestigationWorker:
    """Background async worker polling SQLite agent_jobs and running deterministic baseline."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        backup_store: BackupStore,
        settings: Settings,
        sse_hub: SSEHub | None = None,
        poll_interval_s: float = 0.5,
    ) -> None:
        self._session_factory = session_factory
        self._backup_store = backup_store
        self._settings = settings
        self._sse_hub = sse_hub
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
                    )
            except Exception:
                pass
            if did_work:
                continue
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._poll_interval_s)
            except TimeoutError:
                continue

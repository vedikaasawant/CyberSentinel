from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from backend.app.backup.engine import BackupConflictError, LocalBackupEngine
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso


@dataclass(slots=True)
class ScheduleStatus:
    """Live scheduler configuration and last run outcome."""

    interval_s: int
    verify_interval_s: int
    enabled: bool
    next_run_at: str | None
    last_result: str | None


class BackupScheduler:
    """APScheduler wrapper managing non-overlapping scheduled backups and verifications."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Any],
        engine: LocalBackupEngine,
        store: BackupStore,
        sse_hub: SSEHub | None = None,
        interval_s: int = 600,
        verify_interval_s: int = 300,
        enabled: bool = True,
    ) -> None:
        self._session_factory = session_factory
        self._engine = engine
        self._store = store
        self._sse_hub = sse_hub
        self._interval_s = interval_s
        self._verify_interval_s = verify_interval_s
        self._enabled = enabled
        self._last_result: str | None = None
        self._scheduler = AsyncIOScheduler(timezone="UTC")

    def start(self) -> None:
        """Start APScheduler and register interval jobs if enabled."""
        if not self._scheduler.running:
            self._scheduler.start()
        self._sync_jobs()

    def shutdown(self) -> None:
        """Stop APScheduler cleanly on application shutdown."""
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def reconfigure(self, *, interval_s: int, enabled: bool) -> ScheduleStatus:
        """Update backup schedule interval and enabled state."""
        self._interval_s = interval_s
        self._enabled = enabled
        self._sync_jobs()
        return self.get_status()

    def get_status(self) -> ScheduleStatus:
        """Return live next_run_at from APScheduler and last measured result."""
        next_run: str | None = None
        if self._scheduler.running and self._enabled:
            job = self._scheduler.get_job("scheduled_backup")
            if job is not None and job.next_run_time is not None:
                next_run = format_utc_iso(job.next_run_time)
        return ScheduleStatus(
            interval_s=self._interval_s,
            verify_interval_s=self._verify_interval_s,
            enabled=self._enabled,
            next_run_at=next_run,
            last_result=self._last_result,
        )

    def _sync_jobs(self) -> None:
        if not self._scheduler.running:
            return
        for job_id in ("scheduled_backup", "scheduled_verify"):
            if self._scheduler.get_job(job_id) is not None:
                self._scheduler.remove_job(job_id)
        if not self._enabled:
            return
        self._scheduler.add_job(
            self.run_scheduled_backup_tick,
            "interval",
            seconds=self._interval_s,
            id="scheduled_backup",
            max_instances=1,
            coalesce=True,
        )
        self._scheduler.add_job(
            self.run_scheduled_verify_tick,
            "interval",
            seconds=self._verify_interval_s,
            id="scheduled_verify",
            max_instances=1,
            coalesce=True,
        )

    def run_scheduled_backup_tick(self) -> None:
        """Run scheduled backups across enabled scopes, skipping overlaps cleanly."""
        with self._session_factory() as session:
            scope_ids = [
                str(r[0])
                for r in session.execute(
                    text("SELECT id FROM protected_scopes WHERE backup_enabled = 1")
                ).fetchall()
            ]
        for sid in scope_ids:
            try:
                res = self._engine.create_backup(sid, trigger="scheduled", actor="scheduler")
                self._last_result = res.status
            except BackupConflictError:
                self._last_result = "skipped_overlap"
            except Exception as exc:
                self._last_result = f"failed:{exc}"

    def run_scheduled_verify_tick(self) -> None:
        """Run sampled verification on the latest unverified complete snapshot."""
        with self._session_factory() as session:
            with session.begin():
                snap = session.execute(
                    text(
                        """
                        SELECT id FROM backup_snapshots
                        WHERE status = 'complete' AND integrity_status = 'unverified'
                        ORDER BY completed_at DESC
                        LIMIT 1
                        """
                    )
                ).first()
                if snap is None:
                    return
                verify_snapshot(
                    session,
                    self._store,
                    snapshot_id=str(snap[0]),
                    depth="sampled",
                    actor="scheduler",
                    sse_hub=self._sse_hub,
                )

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.backup.manifest import build_snapshot_manifest
from backend.app.backup.store import BackupStore
from backend.app.backup.structure import validate_file_structure
from backend.app.core.audit import append_audit_entry
from backend.app.core.entropy import shannon_entropy
from backend.app.core.hashing import canonical_json, canonical_sha256
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso, utc_now_iso
from backend.app.detect.engine import evaluate_events
from backend.app.detect.rules.base import StoredEventView
from backend.app.sandbox.baseline import classify_file_type
from backend.app.sandbox.paths import SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS


class BackupConflictError(Exception):
    """Raised when a backup job is already running for the scope."""


class BackupNotFoundError(Exception):
    """Raised when scope or snapshot does not exist."""


@dataclass(frozen=True, slots=True)
class BackupResult:
    """Result summary of a completed or failed backup job."""

    job_id: str
    snapshot_id: str
    scope_id: str
    status: str
    file_count: int
    total_bytes: int
    new_objects: int
    deduplicated_objects: int
    manifest_sha256: str | None
    error: str | None = None


class BackupEngine(ABC):
    """Abstract backup engine interface (local content-addressed engine or future restic)."""

    @abstractmethod
    def create_backup(
        self,
        scope_id: str,
        *,
        trigger: str = "manual",
        actor: str = "local_operator",
    ) -> BackupResult:
        """Create a snapshot for the given protected scope."""


def emit_r6_backup_event(
    session: Session,
    *,
    endpoint_id: str,
    sandbox_root: str,
    scope_id: str,
    status: str,
    reason: str,
    sse_hub: SSEHub | None = None,
) -> None:
    """Record a backup_event telemetry row and evaluate R6 without creating loops."""
    now = utc_now_iso()
    row = session.execute(
        text("SELECT COALESCE(MAX(seq), 0) FROM telemetry_events WHERE endpoint_id = :ep"),
        {"ep": endpoint_id},
    ).scalar()
    next_seq = int(row or 0) + 1
    payload = {"scope_id": scope_id, "status": status, "reason": reason, "tainted": False}
    payload_json = canonical_json(payload)
    payload_sha = canonical_sha256(payload)
    res = session.execute(
        text(
            """
            INSERT INTO telemetry_events (
              endpoint_id, seq, ts, received_at, type, payload_json, payload_sha256, tainted
            )
            VALUES (:ep, :seq, :ts, :ts, 'backup_event', :pj, :ps, 0)
            """
        ),
        {"ep": endpoint_id, "seq": next_seq, "ts": now, "pj": payload_json, "ps": payload_sha},
    )
    ev_id = int(res.lastrowid)  # type: ignore[arg-type]
    session.execute(
        text("UPDATE endpoints SET last_seq = MAX(last_seq, :seq) WHERE id = :ep"),
        {"ep": endpoint_id, "seq": next_seq},
    )
    det_list = evaluate_events(
        session,
        endpoint_id=endpoint_id,
        sandbox_root=sandbox_root,
        new_events=[
            StoredEventView(
                id=ev_id,
                endpoint_id=endpoint_id,
                seq=next_seq,
                ts=now,
                type="backup_event",
                payload=payload,
                tainted=False,
            )
        ],
    )
    if sse_hub is not None:
        for det in det_list:
            sse_hub.publish(
                "detection.created",
                {
                    "detection_id": det.id,
                    "rule_id": det.rule_id,
                    "severity": det.severity,
                    "incident_id": det.incident_id,
                },
            )
            for ev_type, ev_data in det.sse_events:
                sse_hub.publish(ev_type, ev_data)


def recover_interrupted_backups(
    session_factory: sessionmaker[Session],
    store: BackupStore,
    *,
    sse_hub: SSEHub | None = None,
) -> int:
    """Mark stuck writing snapshots/jobs failed/interrupted and sweep repo/tmp/."""
    removed_tmp = store.sweep_tmp_orphans()
    now = utc_now_iso()
    recovered = 0
    with session_factory() as session:
        with session.begin():
            stuck_snaps = session.execute(
                text(
                    """
                    SELECT bs.id, bs.scope_id, bs.job_id, ps.endpoint_id, e.sandbox_root
                    FROM backup_snapshots bs
                    JOIN protected_scopes ps ON ps.id = bs.scope_id
                    JOIN endpoints e ON e.id = ps.endpoint_id
                    WHERE bs.status = 'writing'
                    """
                )
            ).fetchall()
            for snap_id, scope_id, job_id, ep_id, sb_root in stuck_snaps:
                session.execute(
                    text("UPDATE backup_snapshots SET status = 'failed' WHERE id = :id"),
                    {"id": snap_id},
                )
                session.execute(
                    text(
                        """
                        UPDATE backup_jobs
                        SET status = 'interrupted',
                            finished_at = :now,
                            error = 'interrupted_on_startup'
                        WHERE id = :jid AND status = 'running'
                        """
                    ),
                    {"jid": job_id, "now": now},
                )
                emit_r6_backup_event(
                    session,
                    endpoint_id=str(ep_id),
                    sandbox_root=str(sb_root),
                    scope_id=str(scope_id),
                    status="interrupted",
                    reason=f"snapshot_{snap_id}_interrupted",
                    sse_hub=sse_hub,
                )
                recovered += 1

            # Also mark any leftover running jobs without writing snapshots as interrupted
            session.execute(
                text(
                    """
                    UPDATE backup_jobs
                    SET status = 'interrupted', finished_at = :now, error = 'interrupted_on_startup'
                    WHERE status = 'running'
                    """
                ),
                {"now": now},
            )
            if recovered or removed_tmp:
                append_audit_entry(
                    session,
                    actor="system",
                    actor_type="system",
                    action="backup.startup_recovery",
                    target_type="backup_repo",
                    target_id="startup",
                    details={"recovered_snapshots": recovered, "swept_tmp_files": len(removed_tmp)},
                )
    return recovered


class LocalBackupEngine(BackupEngine):
    """Custom content-addressed backup engine backed by SandboxFS and BackupStore."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        store: BackupStore,
        *,
        sse_hub: SSEHub | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = store
        self._sse_hub = sse_hub
        self._scope_locks: dict[str, Lock] = {}
        self._locks_guard = Lock()

    def _get_scope_lock(self, scope_id: str) -> Lock:
        with self._locks_guard:
            if scope_id not in self._scope_locks:
                self._scope_locks[scope_id] = Lock()
            return self._scope_locks[scope_id]

    def create_backup(
        self,
        scope_id: str,
        *,
        trigger: str = "manual",
        actor: str = "local_operator",
        simulate_crash_after_files: int | None = None,
    ) -> BackupResult:
        """Execute a single atomic snapshot for scope_id with deduplication and manifest chain."""
        scope_lock = self._get_scope_lock(scope_id)
        if not scope_lock.acquire(blocking=False):
            raise BackupConflictError(f"Backup already running for scope '{scope_id}'.")

        try:
            return self._execute_locked(
                scope_id,
                trigger=trigger,
                actor=actor,
                simulate_crash_after_files=simulate_crash_after_files,
            )
        finally:
            scope_lock.release()

    def _execute_locked(
        self,
        scope_id: str,
        *,
        trigger: str,
        actor: str,
        simulate_crash_after_files: int | None,
    ) -> BackupResult:
        started_at = utc_now_iso()
        job_id = new_ulid()
        snapshot_id = new_ulid()

        with self._session_factory() as session:
            with session.begin():
                scope_row = session.execute(
                    text(
                        """
                        SELECT ps.endpoint_id, e.sandbox_root
                        FROM protected_scopes ps
                        JOIN endpoints e ON e.id = ps.endpoint_id
                        WHERE ps.id = :sid
                        """
                    ),
                    {"sid": scope_id},
                ).first()
                if scope_row is None:
                    raise BackupNotFoundError(f"Protected scope '{scope_id}' not found.")
                endpoint_id, sandbox_root = str(scope_row[0]), str(scope_row[1])

                running = session.execute(
                    text(
                        "SELECT id FROM backup_jobs "
                        "WHERE scope_id = :sid AND status = 'running' LIMIT 1"
                    ),
                    {"sid": scope_id},
                ).first()
                if running is not None:
                    raise BackupConflictError(f"Backup job '{running[0]}' is already running.")

                prev_snap = session.execute(
                    text(
                        """
                        SELECT id, manifest_sha256
                        FROM backup_snapshots
                        WHERE scope_id = :sid AND status = 'complete'
                        ORDER BY completed_at DESC
                        LIMIT 1
                        """
                    ),
                    {"sid": scope_id},
                ).first()
                prev_snap_id = str(prev_snap[0]) if prev_snap else None
                prev_manifest_sha = str(prev_snap[1]) if prev_snap and prev_snap[1] else None

                session.execute(
                    text(
                        """
                        INSERT INTO backup_jobs (id, scope_id, trigger, status, started_at)
                        VALUES (:id, :sid, :trig, 'running', :started_at)
                        """
                    ),
                    {"id": job_id, "sid": scope_id, "trig": trigger, "started_at": started_at},
                )
                session.execute(
                    text(
                        """
                        INSERT INTO backup_snapshots (
                          id, scope_id, job_id, prev_snapshot_id, status, started_at,
                          prev_manifest_sha256, integrity_status, repo_rel_dir
                        )
                        VALUES (
                          :id, :sid, :jid, :prev_id, 'writing', :started_at,
                          :prev_sha, 'unverified', :repo_dir
                        )
                        """
                    ),
                    {
                        "id": snapshot_id,
                        "sid": scope_id,
                        "jid": job_id,
                        "prev_id": prev_snap_id,
                        "started_at": started_at,
                        "prev_sha": prev_manifest_sha,
                        "repo_dir": f"manifests/{snapshot_id}.json",
                    },
                )

        new_objects = 0
        dedup_objects = 0
        total_bytes = 0
        manifest_entries: list[dict[str, Any]] = []

        try:
            fs = SandboxFS(sandbox_root)
            rel_files = fs.walk_files()
            files_total = len(rel_files)

            with self._session_factory() as session:
                with session.begin():
                    baseline_rows = session.execute(
                        text("SELECT rel_path, id FROM file_baselines WHERE scope_id = :sid"),
                        {"sid": scope_id},
                    ).fetchall()
                    baseline_ids = {str(r[0]): str(r[1]) for r in baseline_rows}

                    for idx, rel_path in enumerate(rel_files, start=1):
                        if (
                            simulate_crash_after_files is not None
                            and idx > simulate_crash_after_files
                        ):
                            raise RuntimeError("Simulated mid-backup crash")

                        target = fs.resolve_path(rel_path, must_exist=True)
                        st = os.lstat(target)
                        data = fs.read_bytes(rel_path)
                        mtime = format_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=UTC))
                        ftype = classify_file_type(rel_path)
                        entropy = shannon_entropy(data)
                        struct_ok, _ = validate_file_structure(ftype, data)
                        struct_int = 1 if struct_ok is not False else 0

                        put_res = self._store.put_object(data)
                        if put_res.deduplicated:
                            dedup_objects += 1
                        else:
                            new_objects += 1
                        total_bytes += put_res.size_bytes

                        file_id = baseline_ids.get(rel_path)
                        if file_id is None:
                            file_id = new_ulid()
                            session.execute(
                                text(
                                    """
                                    INSERT INTO file_baselines (
                                      id, scope_id, rel_path, sha256, size_bytes,
                                      entropy, ftype, mtime, first_seen_at, last_verified_at
                                    )
                                    VALUES (
                                      :id, :sid, :rel, :sha, :sz, :ent, :ft, :mt, :now, :now
                                    )
                                    """
                                ),
                                {
                                    "id": file_id,
                                    "sid": scope_id,
                                    "rel": rel_path,
                                    "sha": put_res.sha256,
                                    "sz": put_res.size_bytes,
                                    "ent": entropy,
                                    "ft": ftype,
                                    "mt": mtime,
                                    "now": started_at,
                                },
                            )
                            baseline_ids[rel_path] = file_id

                        session.execute(
                            text(
                                """
                                INSERT INTO backup_manifest_files (
                                  snapshot_id, file_id, rel_path, sha256, size_bytes,
                                  mtime, entropy, ftype, structure_ok, object_rel_path
                                )
                                VALUES (
                                  :sid, :fid, :rel, :sha, :sz, :mt, :ent, :ft, :sok, :obj
                                )
                                """
                            ),
                            {
                                "sid": snapshot_id,
                                "fid": file_id,
                                "rel": rel_path,
                                "sha": put_res.sha256,
                                "sz": put_res.size_bytes,
                                "mt": mtime,
                                "ent": entropy,
                                "ft": ftype,
                                "sok": struct_int,
                                "obj": put_res.object_rel_path,
                            },
                        )
                        manifest_entries.append(
                            {
                                "file_id": file_id,
                                "rel_path": rel_path,
                                "sha256": put_res.sha256,
                                "size_bytes": put_res.size_bytes,
                                "mtime": mtime,
                                "entropy": entropy,
                                "ftype": ftype,
                                "structure_ok": bool(struct_int),
                                "object_rel_path": put_res.object_rel_path,
                            }
                        )
                        if self._sse_hub is not None:
                            self._sse_hub.publish(
                                "backup.progress",
                                {
                                    "job_id": job_id,
                                    "files_done": idx,
                                    "files_total": files_total,
                                },
                            )

                    completed_at = utc_now_iso()
                    manifest_obj = build_snapshot_manifest(
                        snapshot_id=snapshot_id,
                        scope_id=scope_id,
                        prev_snapshot_id=prev_snap_id,
                        prev_manifest_sha256=prev_manifest_sha,
                        started_at=started_at,
                        completed_at=completed_at,
                        files=manifest_entries,
                    )
                    manifest_sha = self._store.write_manifest_atomic(snapshot_id, manifest_obj)

                    session.execute(
                        text(
                            """
                            UPDATE backup_snapshots
                            SET status = 'complete',
                                completed_at = :completed_at,
                                file_count = :fc,
                                total_bytes = :tb,
                                manifest_sha256 = :msha
                            WHERE id = :id
                            """
                        ),
                        {
                            "id": snapshot_id,
                            "completed_at": completed_at,
                            "fc": len(manifest_entries),
                            "tb": total_bytes,
                            "msha": manifest_sha,
                        },
                    )
                    session.execute(
                        text(
                            """
                            UPDATE backup_jobs
                            SET status = 'success', finished_at = :now
                            WHERE id = :id
                            """
                        ),
                        {"id": job_id, "now": completed_at},
                    )
                    append_audit_entry(
                        session,
                        actor=actor,
                        actor_type="human" if trigger == "manual" else "system",
                        action="backup.completed",
                        target_type="backup_snapshot",
                        target_id=snapshot_id,
                        details={
                            "job_id": job_id,
                            "scope_id": scope_id,
                            "trigger": trigger,
                            "file_count": len(manifest_entries),
                            "total_bytes": total_bytes,
                            "new_objects": new_objects,
                            "deduplicated_objects": dedup_objects,
                        },
                    )

            if self._sse_hub is not None:
                self._sse_hub.publish(
                    "backup.snapshot",
                    {
                        "snapshot_id": snapshot_id,
                        "status": "complete",
                        "integrity_status": "unverified",
                    },
                )

            return BackupResult(
                job_id=job_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                status="success",
                file_count=len(manifest_entries),
                total_bytes=total_bytes,
                new_objects=new_objects,
                deduplicated_objects=dedup_objects,
                manifest_sha256=manifest_sha,
            )

        except (SandboxBoundaryError, Exception) as exc:
            err_msg = str(exc)[:300]
            finished_at = utc_now_iso()
            with self._session_factory() as session:
                with session.begin():
                    session.execute(
                        text("UPDATE backup_snapshots SET status = 'failed' WHERE id = :id"),
                        {"id": snapshot_id},
                    )
                    session.execute(
                        text(
                            """
                            UPDATE backup_jobs
                            SET status = 'failed', finished_at = :now, error = :err
                            WHERE id = :id
                            """
                        ),
                        {"id": job_id, "now": finished_at, "err": err_msg},
                    )
                    append_audit_entry(
                        session,
                        actor=actor,
                        actor_type="system",
                        action="backup.failed",
                        target_type="backup_snapshot",
                        target_id=snapshot_id,
                        details={"job_id": job_id, "error": err_msg},
                    )
                    emit_r6_backup_event(
                        session,
                        endpoint_id=endpoint_id,
                        sandbox_root=sandbox_root,
                        scope_id=scope_id,
                        status="failed",
                        reason=err_msg,
                        sse_hub=self._sse_hub,
                    )
            if self._sse_hub is not None:
                self._sse_hub.publish(
                    "backup.snapshot",
                    {"snapshot_id": snapshot_id, "status": "failed", "integrity_status": "failed"},
                )
            return BackupResult(
                job_id=job_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                status="failed",
                file_count=0,
                total_bytes=0,
                new_objects=new_objects,
                deduplicated_objects=dedup_objects,
                manifest_sha256=None,
                error=err_msg,
            )

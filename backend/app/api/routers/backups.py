from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text

from backend.app.api.models import StrictModel
from backend.app.backup.engine import BackupConflictError, BackupNotFoundError
from backend.app.backup.manifest import list_snapshot_files
from backend.app.backup.verify import (
    VerifyLimitExceededError,
    VerifyNotFoundError,
    VerifyStateError,
    verify_snapshot,
)
from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid
from backend.app.db.repos.settings_repo import upsert_app_setting
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["backups"])


class VerifyRequest(StrictModel):
    """POST /snapshots/{id}/verify body."""

    depth: Literal["metadata", "sampled", "full"]
    sample_seed: int | None = None


class ScheduleUpdateRequest(StrictModel):
    """PUT /backup/schedule body."""

    interval_s: int
    enabled: bool


def _require_ulid(val: str, label: str = "id") -> str:
    if not is_valid_ulid(val):
        raise AppError(status_code=422, code="E_VALIDATION", message=f"Invalid ULID for {label}.")
    return val


@router.get("/scopes/{scope_id}/snapshots")
def list_scope_snapshots(
    scope_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """List snapshots for a protected scope ordered newest first."""
    _require_ulid(scope_id, "scope_id")
    clauses = ["scope_id = :sid"]
    params: dict[str, Any] = {"sid": scope_id, "limit_plus_one": limit + 1}
    if cursor is not None:
        clauses.append("id < :cursor")
        params["cursor"] = cursor

    rows = session.execute(
        text(
            f"""
            SELECT id, job_id, prev_snapshot_id, status, started_at, completed_at,
                   file_count, total_bytes, integrity_status, last_verified_at
            FROM backup_snapshots
            WHERE {" AND ".join(clauses)}
            ORDER BY started_at DESC, id DESC
            LIMIT :limit_plus_one
            """
        ),
        params,
    ).fetchall()
    has_more = len(rows) > limit
    page = rows[:limit]
    items = [
        {
            "id": r[0],
            "job_id": r[1],
            "prev_snapshot_id": r[2],
            "status": r[3],
            "started_at": r[4],
            "completed_at": r[5],
            "file_count": r[6],
            "total_bytes": r[7],
            "integrity_status": r[8],
            "last_verified_at": r[9],
        }
        for r in page
    ]
    next_cursor = str(items[-1]["id"]) if has_more and items else None
    return {"items": items, "next_cursor": next_cursor}


@router.get("/snapshots/{snapshot_id}")
def get_snapshot_detail(
    snapshot_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Get snapshot metadata and its verification history."""
    _require_ulid(snapshot_id, "snapshot_id")
    snap = session.execute(
        text(
            """
            SELECT id, scope_id, job_id, prev_snapshot_id, status, started_at, completed_at,
                   file_count, total_bytes, manifest_sha256, prev_manifest_sha256,
                   integrity_status, last_verified_at, repo_rel_dir
            FROM backup_snapshots
            WHERE id = :id
            """
        ),
        {"id": snapshot_id},
    ).first()
    if snap is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Snapshot not found.")

    ver_rows = session.execute(
        text(
            """
            SELECT id, depth, result, details_json, started_at, finished_at
            FROM snapshot_verifications
            WHERE snapshot_id = :sid
            ORDER BY finished_at DESC
            """
        ),
        {"sid": snapshot_id},
    ).fetchall()

    return {
        "snapshot": {
            "id": snap[0],
            "scope_id": snap[1],
            "job_id": snap[2],
            "prev_snapshot_id": snap[3],
            "status": snap[4],
            "started_at": snap[5],
            "completed_at": snap[6],
            "file_count": snap[7],
            "total_bytes": snap[8],
            "manifest_sha256": snap[9],
            "prev_manifest_sha256": snap[10],
            "integrity_status": snap[11],
            "last_verified_at": snap[12],
            "repo_rel_dir": snap[13],
            "immutability_note": (
                "Local repository is write-once by application convention and tamper-evident "
                "via SHA-256 chains; it is not immutable or ransomware-proof."
            ),
        },
        "verifications": [
            {
                "id": v[0],
                "depth": v[1],
                "result": v[2],
                "details": json.loads(v[3]) if v[3] else None,
                "started_at": v[4],
                "finished_at": v[5],
            }
            for v in ver_rows
        ],
    }


@router.get("/snapshots/{snapshot_id}/files")
def get_snapshot_files(
    snapshot_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """List manifest files inside a snapshot."""
    _require_ulid(snapshot_id, "snapshot_id")
    items, next_cursor = list_snapshot_files(
        session, snapshot_id=snapshot_id, limit=limit, cursor=cursor
    )
    return {"items": items, "next_cursor": next_cursor}


@router.post("/scopes/{scope_id}/backups")
def trigger_manual_backup(
    scope_id: str,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Run a manual backup for a protected scope; reject overlapping runs with 409."""
    _require_ulid(scope_id, "scope_id")
    try:
        res = state.backup_engine.create_backup(scope_id, trigger="manual", actor=actor)
    except BackupNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except BackupConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc

    return {
        "job_id": res.job_id,
        "snapshot_id": res.snapshot_id,
        "status": res.status,
        "file_count": res.file_count,
        "total_bytes": res.total_bytes,
        "new_objects": res.new_objects,
        "deduplicated_objects": res.deduplicated_objects,
        "manifest_sha256": res.manifest_sha256,
        "error": res.error,
    }


@router.get("/backup-jobs/{job_id}")
def get_backup_job(
    job_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Get backup job status and linked snapshot ID."""
    _require_ulid(job_id, "job_id")
    row = session.execute(
        text(
            """
            SELECT bj.id, bj.scope_id, bj.trigger, bj.status, bj.started_at, bj.finished_at,
                   bj.error, bs.id
            FROM backup_jobs bj
            LEFT JOIN backup_snapshots bs ON bs.job_id = bj.id
            WHERE bj.id = :jid
            """
        ),
        {"jid": job_id},
    ).first()
    if row is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Backup job not found.")
    return {
        "id": row[0],
        "scope_id": row[1],
        "trigger": row[2],
        "status": row[3],
        "started_at": row[4],
        "finished_at": row[5],
        "error": row[6],
        "snapshot_id": row[7],
    }


@router.post("/snapshots/{snapshot_id}/verify")
def verify_snapshot_endpoint(
    snapshot_id: str,
    body: VerifyRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Execute metadata, sampled, or full verification on a snapshot."""
    _require_ulid(snapshot_id, "snapshot_id")
    try:
        with state.session_factory() as session:
            with session.begin():
                ver = verify_snapshot(
                    session,
                    state.backup_store,
                    snapshot_id=snapshot_id,
                    depth=body.depth,
                    sample_seed=body.sample_seed,
                    actor=actor,
                    sse_hub=state.sse_hub,
                )
    except VerifyNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except VerifyStateError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc
    except VerifyLimitExceededError as exc:
        raise AppError(status_code=422, code="E_LIMIT_EXCEEDED", message=str(exc)) from exc

    return {
        "verification_id": ver.verification_id,
        "snapshot_id": ver.snapshot_id,
        "depth": ver.depth,
        "result": ver.result,
        "integrity_status": ver.integrity_status,
        "checked_objects": ver.checked_objects,
        "failed_objects": list(ver.failed_objects),
        "notes": list(ver.notes),
        "duration_ms": ver.duration_ms,
    }


@router.get("/backup/schedule")
def get_backup_schedule(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Return current backup schedule configuration and next run timestamp."""
    st = state.backup_scheduler.get_status()
    return {
        "interval_s": st.interval_s,
        "verify_interval_s": st.verify_interval_s,
        "enabled": st.enabled,
        "next_run_at": st.next_run_at,
        "last_result": st.last_result,
    }


@router.put("/backup/schedule")
def update_backup_schedule(
    body: ScheduleUpdateRequest,
    actor: Annotated[str, Depends(require_scope("admin"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Update scheduled backup interval (30..86400 s) and enabled state with audit log."""
    if not (30 <= body.interval_s <= 86400):
        raise AppError(
            status_code=422,
            code="E_VALIDATION",
            message="interval_s must be between 30 and 86400 seconds.",
        )

    st = state.backup_scheduler.reconfigure(interval_s=body.interval_s, enabled=body.enabled)
    with state.session_factory() as session:
        with session.begin():
            upsert_app_setting(
                session,
                key="backup_interval_s",
                value=body.interval_s,
                updated_by=actor,
            )
            upsert_app_setting(
                session,
                key="backup_schedule_enabled",
                value=body.enabled,
                updated_by=actor,
            )
            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="backup.schedule_updated",
                target_type="backup_schedule",
                target_id="default",
                details={"interval_s": body.interval_s, "enabled": body.enabled},
            )
    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return {
        "interval_s": st.interval_s,
        "verify_interval_s": st.verify_interval_s,
        "enabled": st.enabled,
        "next_run_at": st.next_run_at,
        "last_result": st.last_result,
    }

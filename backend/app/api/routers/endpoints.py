from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text

from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid
from backend.app.deps import AppStateDep, DbSessionDep, require_scope
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.paths import SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS

router = APIRouter(prefix="/api/v1", tags=["endpoints"])


def _require_ulid(value: str, label: str = "id") -> str:
    if not is_valid_ulid(value):
        raise AppError(status_code=422, code="E_VALIDATION", message=f"Invalid ULID for {label}.")
    return value


@router.get("/endpoints")
def list_endpoints(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """List registered endpoints with live heartbeat state."""
    rows = session.execute(
        text(
            """
            SELECT id, hostname, os, collector_version, status,
                   heartbeat_interval_s, last_heartbeat_at, last_seq, criticality
            FROM endpoints
            ORDER BY created_at DESC
            """
        )
    ).fetchall()
    return {
        "items": [
            {
                "id": r[0],
                "hostname": r[1],
                "os": r[2],
                "collector_version": r[3],
                "status": r[4],
                "heartbeat_interval_s": int(r[5]),
                "last_heartbeat_at": r[6],
                "last_seq": int(r[7]),
                "criticality": r[8],
            }
            for r in rows
        ],
        "next_cursor": None,
    }


@router.get("/endpoints/{endpoint_id}")
def get_endpoint_detail(
    endpoint_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Get endpoint detail and protected scopes."""
    _require_ulid(endpoint_id, "endpoint_id")
    ep = session.execute(
        text(
            """
            SELECT id, hostname, os, collector_version, sandbox_root, criticality,
                   status, heartbeat_interval_s, last_heartbeat_at, last_seq, created_at
            FROM endpoints WHERE id = :id
            """
        ),
        {"id": endpoint_id},
    ).first()
    if ep is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Endpoint not found.")

    scopes = session.execute(
        text(
            "SELECT id, rel_path, label, criticality, backup_enabled "
            "FROM protected_scopes WHERE endpoint_id = :ep_id ORDER BY rel_path"
        ),
        {"ep_id": endpoint_id},
    ).fetchall()
    return {
        "endpoint": {
            "id": ep[0],
            "hostname": ep[1],
            "os": ep[2],
            "collector_version": ep[3],
            "sandbox_root": ep[4],
            "criticality": ep[5],
            "status": ep[6],
            "heartbeat_interval_s": int(ep[7]),
            "last_heartbeat_at": ep[8],
            "last_seq": int(ep[9]),
            "created_at": ep[10],
        },
        "scopes": [
            {
                "id": s[0],
                "rel_path": s[1],
                "label": s[2],
                "criticality": s[3],
                "backup_enabled": bool(s[4]),
            }
            for s in scopes
        ],
    }


@router.get("/endpoints/{endpoint_id}/telemetry")
def get_endpoint_telemetry(
    endpoint_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    event_type: str | None = Query(default=None, alias="type"),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return paginated sanitized telemetry events for an endpoint."""
    _require_ulid(endpoint_id, "endpoint_id")
    clauses = ["endpoint_id = :ep_id"]
    params: dict[str, Any] = {"ep_id": endpoint_id, "limit_plus_one": limit + 1}
    if event_type:
        clauses.append("type = :ev_type")
        params["ev_type"] = event_type
    if cursor is not None:
        if not cursor.isdigit():
            raise AppError(status_code=422, code="E_VALIDATION", message="Invalid cursor.")
        clauses.append("id < :cursor_id")
        params["cursor_id"] = int(cursor)

    rows = session.execute(
        text(
            f"""
            SELECT id, seq, ts, received_at, type, payload_json, payload_sha256, tainted
            FROM telemetry_events
            WHERE {" AND ".join(clauses)}
            ORDER BY id DESC
            LIMIT :limit_plus_one
            """
        ),
        params,
    ).fetchall()
    has_more = len(rows) > limit
    page = rows[:limit]
    items = [
        {
            "id": int(r[0]),
            "seq": int(r[1]),
            "ts": r[2],
            "received_at": r[3],
            "type": r[4],
            "payload": json.loads(r[5]),
            "payload_sha256": r[6],
            "tainted": bool(r[7]),
        }
        for r in page
    ]
    next_cursor = str(items[-1]["id"]) if has_more and items else None
    return {"items": items, "next_cursor": next_cursor}


@router.get("/endpoints/{endpoint_id}/processes")
def get_endpoint_processes(
    endpoint_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """Return recent sanitized process_start events."""
    _require_ulid(endpoint_id, "endpoint_id")
    rows = session.execute(
        text(
            """
            SELECT id, ts, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :ep_id AND type = 'process_start'
            ORDER BY id DESC
            LIMIT :limit
            """
        ),
        {"ep_id": endpoint_id, "limit": limit},
    ).fetchall()
    items = []
    for r in rows:
        p = json.loads(r[2])
        items.append(
            {
                "event_id": int(r[0]),
                "pid": p.get("pid"),
                "name_untrusted": p.get("name_untrusted", ""),
                "cmdline_untrusted": p.get("cmdline_untrusted", ""),
                "parent_untrusted": p.get("parent_name_untrusted", ""),
                "started_at": p.get("started_at") or r[1],
                "tainted": bool(r[3]),
            }
        )
    return {"items": items, "next_cursor": None}


@router.get("/endpoints/{endpoint_id}/heartbeats")
def get_endpoint_heartbeats(
    endpoint_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=60, ge=1, le=200),
) -> dict[str, Any]:
    """Return heartbeat series and R7 gap detections for an endpoint."""
    _require_ulid(endpoint_id, "endpoint_id")
    hb_rows = session.execute(
        text(
            """
            SELECT seq, ts, received_at
            FROM telemetry_events
            WHERE endpoint_id = :ep_id AND type = 'heartbeat'
            ORDER BY id DESC
            LIMIT :limit
            """
        ),
        {"ep_id": endpoint_id, "limit": limit},
    ).fetchall()
    gap_rows = session.execute(
        text(
            """
            SELECT id, ts, severity, summary
            FROM detections
            WHERE endpoint_id = :ep_id AND rule_id = 'R7'
            ORDER BY ts DESC
            LIMIT 50
            """
        ),
        {"ep_id": endpoint_id},
    ).fetchall()
    return {
        "series": [{"seq": int(r[0]), "ts": r[1], "received_at": r[2]} for r in reversed(hb_rows)],
        "gaps": [
            {"detection_id": r[0], "ts": r[1], "severity": r[2], "summary": r[3]} for r in gap_rows
        ],
    }


@router.get("/scopes/{scope_id}/files")
def get_scope_files(
    scope_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """List FIM baseline files for a protected scope."""
    _require_ulid(scope_id, "scope_id")
    rows = session.execute(
        text(
            """
            SELECT id, rel_path, sha256, size_bytes, entropy, ftype, mtime, last_verified_at
            FROM file_baselines
            WHERE scope_id = :scope_id
            ORDER BY rel_path ASC
            LIMIT :limit
            """
        ),
        {"scope_id": scope_id, "limit": limit},
    ).fetchall()
    return {
        "items": [
            {
                "file_id": r[0],
                "rel_path_untrusted": r[1],
                "sha256": r[2],
                "size_bytes": int(r[3]),
                "entropy": float(r[4]),
                "ftype": r[5],
                "mtime": r[6],
                "last_verified_at": r[7],
            }
            for r in rows
        ],
        "next_cursor": None,
    }


@router.post("/scopes/{scope_id}/baseline")
def rebuild_scope_baseline(
    scope_id: str,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Scan protected scope via SandboxFS and update file_baselines."""
    _require_ulid(scope_id, "scope_id")
    with state.session_factory() as session:
        row = session.execute(
            text(
                """
                SELECT e.sandbox_root, ps.rel_path
                FROM protected_scopes ps
                JOIN endpoints e ON e.id = ps.endpoint_id
                WHERE ps.id = :scope_id
                """
            ),
            {"scope_id": scope_id},
        ).first()
        if row is None:
            raise AppError(status_code=404, code="E_NOT_FOUND", message="Scope not found.")
        sandbox_root = str(row[0])

    try:
        fs = SandboxFS(sandbox_root)
    except SandboxBoundaryError as exc:
        raise AppError(
            status_code=422,
            code="E_SANDBOX_INVALID",
            message=f"Sandbox boundary validation failed: {exc}",
        ) from exc

    with state.session_factory() as session:
        with session.begin():
            scan_res = scan_scope_baseline(session, scope_id=scope_id, fs=fs)
            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="scope.baseline_rebuilt",
                target_type="protected_scope",
                target_id=scope_id,
                details={
                    "scanned_count": scan_res.scanned_count,
                    "skipped_count": len(scan_res.skipped_files),
                },
            )

    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return {
        "scope_id": scope_id,
        "scanned_count": scan_res.scanned_count,
        "skipped_files": list(scan_res.skipped_files),
        "completed_at": scan_res.completed_at,
    }


@router.get("/detections")
def list_detections(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    rule_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """List persisted deterministic detections ordered newest first."""
    clauses = []
    params: dict[str, Any] = {"limit": limit}
    if rule_id:
        clauses.append("rule_id = :rule_id")
        params["rule_id"] = rule_id
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = session.execute(
        text(
            f"""
            SELECT id, rule_id, endpoint_id, incident_id, ts, severity, summary, event_ids_json
            FROM detections
            {where_sql}
            ORDER BY ts DESC
            LIMIT :limit
            """
        ),
        params,
    ).fetchall()
    return {
        "items": [
            {
                "id": r[0],
                "rule_id": r[1],
                "endpoint_id": r[2],
                "incident_id": r[3],
                "ts": r[4],
                "severity": r[5],
                "summary": r[6],
                "event_ids": json.loads(r[7]),
            }
            for r in rows
        ],
        "next_cursor": None,
    }

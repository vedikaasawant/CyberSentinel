from __future__ import annotations

import html
import threading
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from lab.simulate import run_scenario, undo_simulation
from pydantic import BaseModel, ConfigDict
from sqlalchemy import text

from backend.app.agent.budgets import query_daily_tokens_used
from backend.app.approvals.service import expire_stale_approvals
from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid, new_ulid
from backend.app.core.time import parse_utc_iso, utc_now_iso
from backend.app.db.session import db_transaction
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["overview-reports-lab"])


class LabSimulationRequest(BaseModel):
    """Strict allowlisted lab simulation trigger (requires LAB_MODE=true)."""

    model_config = ConfigDict(extra="forbid")
    scenario_id: Literal["S01", "S02", "S03", "S08", "undo"] = "S01"


@router.get("/overview")
def get_overview_dashboard(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Return real DB-derived overview metrics, severity breakdown, backup health & timeline."""
    with db_transaction(state.session_factory) as session:
        expire_stale_approvals(session, sse_hub=state.sse_hub)
        return _build_overview_payload(session, state)


def _build_overview_payload(session: Any, state: AppStateDep) -> dict[str, Any]:
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    open_rows = session.execute(
        text(
            """
            SELECT COALESCE(final_severity, rule_severity) AS sev, COUNT(*)
            FROM incidents
            WHERE status NOT IN ('resolved', 'closed_benign')
            GROUP BY sev
            """
        )
    ).fetchall()
    for sev, cnt in open_rows:
        key = str(sev).lower()
        if key in sev_counts:
            sev_counts[key] += int(cnt)

    all_sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    all_sev_rows = session.execute(
        text(
            "SELECT COALESCE(final_severity, rule_severity) AS sev, COUNT(*) "
            "FROM incidents GROUP BY sev"
        )
    ).fetchall()
    for sev, cnt in all_sev_rows:
        key = str(sev).lower()
        if key in all_sev_counts:
            all_sev_counts[key] += int(cnt)

    ep_rows = session.execute(
        text(
            "SELECT id, hostname, status, last_heartbeat_at FROM endpoints "
            "ORDER BY COALESCE(last_heartbeat_at, created_at) DESC"
        )
    ).fetchall()
    endpoints_total = len(ep_rows)
    endpoints_online = sum(1 for r in ep_rows if str(r[2]) == "online")
    last_hb_age_s: float | None = None
    if ep_rows and ep_rows[0][3]:
        last_hb_age_s = round(
            max(0.0, (datetime.now(UTC) - parse_utc_iso(str(ep_rows[0][3]))).total_seconds()),
            1,
        )

    pending_apprs = int(
        session.execute(
            text("SELECT COUNT(*) FROM approval_requests WHERE status = 'pending'")
        ).scalar()
        or 0
    )

    last_snap = session.execute(
        text(
            "SELECT id, status, integrity_status, file_count, completed_at, last_verified_at "
            "FROM backup_snapshots ORDER BY started_at DESC LIMIT 1"
        )
    ).first()

    rest_row = session.execute(
        text(
            "SELECT id, status, rto_s, data_loss_window_s, finished_at "
            "FROM restoration_jobs ORDER BY started_at DESC LIMIT 1"
        )
    ).first()

    recent_incidents = session.execute(
        text(
            """
            SELECT id, title, category, status, COALESCE(final_severity, rule_severity) AS sev,
                   analysis_mode, detected_at
            FROM incidents
            ORDER BY detected_at DESC
            LIMIT 8
            """
        )
    ).fetchall()

    recent_audit = session.execute(
        text(
            "SELECT id, ts, actor, actor_type, action, target_type, target_id "
            "FROM audit_logs ORDER BY id DESC LIMIT 10"
        )
    ).fetchall()

    recent_events = session.execute(
        text(
            "SELECT d.id, d.rule_id, d.ts, d.severity, d.summary, d.incident_id "
            "FROM detections d ORDER BY d.ts DESC LIMIT 10"
        )
    ).fetchall()

    csnap = state.llm_circuit_breaker.snapshot()
    return {
        "endpoints": {
            "total": endpoints_total,
            "online": endpoints_online,
            "last_heartbeat_age_s": last_hb_age_s,
            "primary_status": str(ep_rows[0][2]) if ep_rows else "inactive",
        },
        "incidents": {
            "active_total": sum(sev_counts.values()),
            "critical_high": sev_counts["critical"] + sev_counts["high"],
            "open_by_severity": sev_counts,
            "all_by_severity": all_sev_counts,
        },
        "pending_approvals": pending_apprs,
        "backup": {
            "last_snapshot": (
                {
                    "id": str(last_snap[0]),
                    "status": str(last_snap[1]),
                    "integrity_status": str(last_snap[2]),
                    "file_count": int(last_snap[3]),
                    "completed_at": str(last_snap[4]) if last_snap[4] else None,
                    "last_verified_at": str(last_snap[5]) if last_snap[5] else None,
                }
                if last_snap is not None
                else None
            ),
        },
        "recovery": (
            {
                "last_restoration_id": str(rest_row[0]),
                "status": str(rest_row[1]),
                "rto_s": float(rest_row[2]) if rest_row[2] is not None else None,
                "data_loss_window_s": float(rest_row[3]) if rest_row[3] is not None else None,
                "finished_at": str(rest_row[4]) if rest_row[4] else None,
            }
            if rest_row is not None
            else None
        ),
        "agent": {
            "analysis_mode": state.settings.analysis_mode,
            "provider": state.settings.llm_provider,
            "model": state.settings.llm_model,
            "configured": state.settings.gemini_configured,
            "circuit_state": csnap.state,
            "tokens_today": query_daily_tokens_used(session),
            "budget_today": state.settings.daily_token_budget,
        },
        "lab_mode": state.settings.lab_mode,
        "recent_incidents": [
            {
                "id": str(r[0]),
                "title": str(r[1]),
                "category": str(r[2]),
                "status": str(r[3]),
                "severity": str(r[4]),
                "analysis_mode": str(r[5]),
                "detected_at": str(r[6]),
            }
            for r in recent_incidents
        ],
        "recent_detections": [
            {
                "id": str(r[0]),
                "rule_id": str(r[1]),
                "ts": str(r[2]),
                "severity": str(r[3]),
                "summary": str(r[4]),
                "incident_id": str(r[5]) if r[5] else None,
            }
            for r in recent_events
        ],
        "recent_activity": [
            {
                "id": int(r[0]),
                "ts": str(r[1]),
                "actor": str(r[2]),
                "actor_type": str(r[3]),
                "action": str(r[4]),
                "target_type": str(r[5]) if r[5] else None,
                "target_id": str(r[6]) if r[6] else None,
            }
            for r in recent_audit
        ],
    }


@router.get("/reports")
def list_all_reports(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """List persisted incident investigation reports across all incidents."""
    rows = session.execute(
        text(
            """
            SELECT r.id, r.incident_id, r.version, r.status, r.generated_by,
                   r.facts_sha256, r.created_at, i.title, i.category,
                   COALESCE(i.final_severity, i.rule_severity) AS sev
            FROM reports r
            JOIN incidents i ON i.id = r.incident_id
            ORDER BY r.created_at DESC, r.version DESC
            LIMIT :lim
            """
        ),
        {"lim": limit},
    ).fetchall()
    return {
        "items": [
            {
                "id": str(r[0]),
                "incident_id": str(r[1]),
                "version": int(r[2]),
                "status": str(r[3]),
                "generated_by": str(r[4]),
                "facts_sha256": str(r[5]),
                "created_at": str(r[6]),
                "incident_title": str(r[7]),
                "category": str(r[8]),
                "severity": str(r[9]),
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router.get("/reports/{report_id}/export")
def export_report(
    report_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    format: Literal["md", "html"] = Query(default="md"),
) -> Response:
    """Export factual incident report as Markdown or printable HTML/PDF."""
    if not is_valid_ulid(report_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid report_id ULID.")
    row = session.execute(
        text("SELECT narrative_md, facts_sha256 FROM reports WHERE id = :id"),
        {"id": report_id},
    ).first()
    if row is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Report not found.")
    narrative = str(row[0])
    if format == "md":
        return Response(
            content=narrative,
            media_type="text/markdown",
            headers={
                "Content-Disposition": f'attachment; filename="cybersentinel-report-{report_id}.md"'
            },
        )
    escaped = html.escape(narrative)
    html_doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CyberSentinel Incident Report {html.escape(report_id)}</title>
  <style>
    @page {{ size: A4 portrait; margin: 15mm; }}
    body {{
      font-family: system-ui, sans-serif; color: #1a2230;
      max-width: 820px; margin: 24px auto; line-height: 1.5;
    }}
    pre {{
      white-space: pre-wrap; font-family: inherit; font-size: 14px;
      background: #f8fafc; padding: 18px; border: 1px solid #d9dee5; border-radius: 6px;
    }}
    @media print {{ .btn {{ display: none; }} }}
    .btn {{
      padding: 6px 12px; background: #1f4e79; color: #fff; border: 0;
      border-radius: 4px; cursor: pointer; margin-bottom: 12px;
    }}
  </style>
</head>
<body>
  <button class="btn" onclick="window.print()">Print / Save as PDF</button>
  <pre>{escaped}</pre>
</body>
</html>
"""
    return Response(content=html_doc, media_type="text/html")


@router.get("/snapshots")
def list_all_snapshots(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    before: str | None = Query(default=None),
    integrity: Literal["all", "verified", "unverified", "failed"] = Query(default="all"),
    search: str | None = Query(default=None),
) -> dict[str, Any]:
    """List backup snapshots across all protected scopes with search, pagination, and totals."""
    clauses = ["1=1"]
    params: dict[str, Any] = {"lim": limit, "off": offset}
    if before:
        clauses.append("COALESCE(bs.completed_at, bs.started_at) <= :before")
        params["before"] = before.strip()
    if integrity == "verified":
        clauses.append("bs.integrity_status IN ('metadata_ok', 'sampled_ok', 'full_ok')")
    elif integrity in ("unverified", "failed"):
        clauses.append("bs.integrity_status = :ist")
        params["ist"] = integrity
    if search and search.strip():
        clauses.append(
            "(LOWER(bs.id) LIKE :q OR LOWER(ps.label) LIKE :q OR "
            "LOWER(bs.integrity_status) LIKE :q OR LOWER(bs.status) LIKE :q OR "
            "LOWER(COALESCE(bs.completed_at, bs.started_at)) LIKE :q)"
        )
        params["q"] = f"%{search.strip().lower()}%"

    where_sql = " AND ".join(clauses)
    filtered_total = int(
        session.execute(
            text(
                f"SELECT COUNT(*) FROM backup_snapshots bs "
                f"JOIN protected_scopes ps ON ps.id = bs.scope_id WHERE {where_sql}"
            ),
            params,
        ).scalar()
        or 0
    )
    total_all = int(session.execute(text("SELECT COUNT(*) FROM backup_snapshots")).scalar() or 0)
    verified_total = int(
        session.execute(
            text(
                "SELECT COUNT(*) FROM backup_snapshots "
                "WHERE integrity_status IN ('metadata_ok', 'sampled_ok', 'full_ok')"
            )
        ).scalar()
        or 0
    )

    rows = session.execute(
        text(
            f"""
            SELECT bs.id, bs.scope_id, ps.label, bs.status, bs.integrity_status,
                   bs.file_count, bs.total_bytes, bs.started_at, bs.completed_at,
                   bs.last_verified_at
            FROM backup_snapshots bs
            JOIN protected_scopes ps ON ps.id = bs.scope_id
            WHERE {where_sql}
            ORDER BY bs.started_at DESC, bs.id DESC
            LIMIT :lim OFFSET :off
            """
        ),
        params,
    ).fetchall()
    has_more = (offset + len(rows)) < filtered_total
    return {
        "items": [
            {
                "id": str(r[0]),
                "scope_id": str(r[1]),
                "scope_label": str(r[2]),
                "status": str(r[3]),
                "integrity_status": str(r[4]),
                "file_count": int(r[5]),
                "total_bytes": int(r[6]),
                "started_at": str(r[7]),
                "completed_at": str(r[8]) if r[8] else None,
                "last_verified_at": str(r[9]) if r[9] else None,
            }
            for r in rows
        ],
        "total": filtered_total,
        "total_all": total_all,
        "verified_total": verified_total,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": (offset + len(rows)) if has_more else None,
    }


@router.get("/investigations")
def list_all_investigations(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """List agent and baseline investigation runs across all incidents."""
    rows = session.execute(
        text(
            """
            SELECT ai.id, ai.incident_id, i.title, i.category,
                   COALESCE(i.final_severity, i.rule_severity) AS sev,
                   ai.job_id, ai.mode, ai.status, ai.provider, ai.model,
                   ai.steps_used, ai.tokens_in, ai.tokens_out,
                   ai.termination_reason, ai.started_at, ai.ended_at
            FROM agent_investigations ai
            JOIN incidents i ON i.id = ai.incident_id
            ORDER BY ai.started_at DESC, ai.id DESC
            LIMIT :lim
            """
        ),
        {"lim": limit},
    ).fetchall()
    return {
        "items": [
            {
                "id": str(r[0]),
                "incident_id": str(r[1]),
                "incident_title": str(r[2]),
                "incident_category": str(r[3]),
                "incident_severity": str(r[4]),
                "job_id": str(r[5]),
                "mode": str(r[6]),
                "status": str(r[7]),
                "provider": r[8],
                "model": r[9],
                "steps_used": int(r[10]),
                "tokens_in": int(r[11]),
                "tokens_out": int(r[12]),
                "termination_reason": r[13],
                "started_at": str(r[14]),
                "ended_at": r[15],
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router.post("/lab/simulations")
def trigger_lab_simulation(
    body: LabSimulationRequest,
    actor: Annotated[str, Depends(require_scope("admin"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Run an allowlisted synthetic scenario exclusively against CS_SANDBOX_ROOT (LAB_MODE=true)."""
    if not state.settings.lab_mode:
        raise AppError(
            status_code=403,
            code="E_LAB_DISABLED",
            message="Lab simulations require LAB_MODE=true in local settings.",
        )

    sandbox_root = state.settings.cs_sandbox_root
    run_id = new_ulid()
    with state.session_factory() as session:
        with session.begin():
            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action=f"lab.simulation.{body.scenario_id}",
                target_type="sandbox",
                target_id=str(sandbox_root),
                details={"run_id": run_id, "scenario_id": body.scenario_id},
            )

    def _exec() -> None:
        if body.scenario_id == "undo":
            undo_simulation(sandbox_root, lab_mode=True)
        else:
            run_scenario(body.scenario_id, sandbox_root, lab_mode=True, delay_s=0.08)

    threading.Thread(target=_exec, daemon=True).start()
    return {
        "run_id": run_id,
        "scenario_id": body.scenario_id,
        "started_at": utc_now_iso(),
        "status": "started",
    }

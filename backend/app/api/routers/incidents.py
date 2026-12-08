from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import Field
from sqlalchemy import text

from backend.app.agent.budgets import query_daily_tokens_used
from backend.app.agent.llm.gemini import get_gemini_capabilities
from backend.app.agent.llm.ollama import get_ollama_capabilities
from backend.app.agent.queue import JobEnqueueConflictError, enqueue_investigation_job
from backend.app.api.models import StrictModel
from backend.app.approvals.service import expire_stale_approvals
from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.db.session import db_transaction
from backend.app.deps import AppStateDep, DbSessionDep, require_scope
from backend.app.incidents.evidence import identify_affected_files, store_evidence_item
from backend.app.incidents.manager import MAX_REINVESTIGATIONS, transition_incident_status
from backend.app.incidents.severity import SEVERITY_ORDER, InvalidLifecycleTransitionError
from backend.app.incidents.timeline import build_incident_timeline

router = APIRouter(prefix="/api/v1", tags=["incidents"])


class ReinvestigateRequest(StrictModel):
    """POST /incidents/{id}/reinvestigate request payload."""

    mode: Literal["agent", "baseline"] = "baseline"


class CloseIncidentRequest(StrictModel):
    """POST /incidents/{id}/close request payload."""

    reason: Literal["resolved", "closed_benign", "needs_human"]
    note: str = Field(min_length=1, max_length=500)


def _require_ulid(val: str, label: str = "id") -> str:
    if not is_valid_ulid(val):
        raise AppError(status_code=422, code="E_VALIDATION", message=f"Invalid ULID for {label}.")
    return val


def _ensure_incident_exists(session: DbSessionDep, incident_id: str) -> None:
    _require_ulid(incident_id, "incident_id")
    row = session.execute(
        text("SELECT id FROM incidents WHERE id = :id"), {"id": incident_id}
    ).first()
    if row is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Incident not found.")


@router.get("/incidents")
def list_incidents(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    sort: Literal["detected_at_desc", "detected_at_asc", "severity_desc"] = Query(
        default="detected_at_desc"
    ),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """List incidents with filtering, sorting, and cursor pagination."""
    clauses: list[str] = []
    params: dict[str, Any] = {}
    if status:
        clauses.append("status = :status")
        params["status"] = status
    if severity:
        clauses.append("COALESCE(final_severity, rule_severity) = :severity")
        params["severity"] = severity
    if category:
        clauses.append("category = :category")
        params["category"] = category

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_transaction(state.session_factory) as session:
        expire_stale_approvals(session, sse_hub=state.sse_hub)
        rows = session.execute(
            text(
                f"""
                SELECT id, endpoint_id, scope_id, title, category, status,
                       rule_severity, final_severity, confidence, analysis_mode,
                       first_suspicious_at, last_event_at, detected_at, resolved_at
                FROM incidents
                {where_sql}
                """
            ),
            params,
        ).fetchall()

    items = [
        {
            "id": str(r[0]),
            "endpoint_id": str(r[1]),
            "scope_id": str(r[2]) if r[2] else None,
            "title": str(r[3]),
            "category": str(r[4]),
            "status": str(r[5]),
            "rule_severity": str(r[6]),
            "final_severity": str(r[7]) if r[7] else None,
            "severity": str(r[7] or r[6]),
            "confidence": str(r[8]) if r[8] else None,
            "analysis_mode": str(r[9]),
            "first_suspicious_at": str(r[10]) if r[10] else None,
            "last_event_at": str(r[11]) if r[11] else None,
            "detected_at": str(r[12]),
            "resolved_at": str(r[13]) if r[13] else None,
        }
        for r in rows
    ]

    if sort == "detected_at_asc":
        items.sort(key=lambda x: (x["detected_at"], x["id"]))
    elif sort == "severity_desc":
        items.sort(
            key=lambda x: (-SEVERITY_ORDER.get(x["severity"], 0), x["detected_at"], x["id"]),
        )
    else:
        items.sort(key=lambda x: (x["detected_at"], x["id"]), reverse=True)

    offset = 0
    if cursor is not None:
        if not cursor.isdigit():
            raise AppError(status_code=422, code="E_VALIDATION", message="Invalid cursor.")
        offset = int(cursor)

    page = items[offset : offset + limit]
    next_cursor = str(offset + limit) if (offset + limit) < len(items) else None
    return {"items": page, "next_cursor": next_cursor}


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Get incident detail, attached detections, assessment, investigation, and latest approval."""
    _require_ulid(incident_id, "incident_id")
    with db_transaction(state.session_factory) as session:
        expire_stale_approvals(session, sse_hub=state.sse_hub)
        inc = session.execute(
            text(
                """
                SELECT id, endpoint_id, scope_id, title, category, status,
                       rule_severity, final_severity, confidence, analysis_mode,
                       dedupe_key, first_suspicious_at, last_event_at, detected_at,
                       resolved_at, assessment_json, created_at
                FROM incidents WHERE id = :id
                """
            ),
            {"id": incident_id},
        ).first()
        if inc is None:
            raise AppError(status_code=404, code="E_NOT_FOUND", message="Incident not found.")

        det_rows = session.execute(
            text(
                """
                SELECT id, rule_id, endpoint_id, ts, severity, summary, event_ids_json
                FROM detections
                WHERE incident_id = :iid
                ORDER BY ts ASC, id ASC
                """
            ),
            {"iid": incident_id},
        ).fetchall()

        inv_row = session.execute(
            text(
                """
                SELECT id, job_id, mode, status, steps_used, tokens_in, tokens_out,
                       termination_reason, started_at, ended_at
                FROM agent_investigations
                WHERE incident_id = :iid
                ORDER BY started_at DESC
                LIMIT 1
                """
            ),
            {"iid": incident_id},
        ).first()

        rec_row = session.execute(
            text(
                """
                SELECT id, status, overall_confidence, plan_hash, rpo_estimate_s, created_at
                FROM recovery_recommendations
                WHERE incident_id = :iid
                ORDER BY created_at DESC
                LIMIT 1
                """
            ),
            {"iid": incident_id},
        ).first()

        appr_row = session.execute(
            text(
                """
                SELECT id, kind, status, expires_at, created_at
                FROM approval_requests
                WHERE incident_id = :iid
                ORDER BY created_at DESC, id DESC
                LIMIT 1
                """
            ),
            {"iid": incident_id},
        ).first()

        return {
            "incident": {
                "id": str(inc[0]),
                "endpoint_id": str(inc[1]),
                "scope_id": str(inc[2]) if inc[2] else None,
                "title": str(inc[3]),
                "category": str(inc[4]),
                "status": str(inc[5]),
                "rule_severity": str(inc[6]),
                "final_severity": str(inc[7]) if inc[7] else None,
                "severity": str(inc[7] or inc[6]),
                "confidence": str(inc[8]) if inc[8] else None,
                "analysis_mode": str(inc[9]),
                "dedupe_key": str(inc[10]),
                "first_suspicious_at": str(inc[11]) if inc[11] else None,
                "last_event_at": str(inc[12]) if inc[12] else None,
                "detected_at": str(inc[13]),
                "resolved_at": str(inc[14]) if inc[14] else None,
                "created_at": str(inc[16]),
            },
            "detections": [
                {
                    "id": str(r[0]),
                    "rule_id": str(r[1]),
                    "endpoint_id": str(r[2]),
                    "ts": str(r[3]),
                    "severity": str(r[4]),
                    "summary": str(r[5]),
                    "event_ids": json.loads(str(r[6])),
                }
                for r in det_rows
            ],
            "assessment": json.loads(str(inc[15])) if inc[15] else None,
            "current_investigation": (
                {
                    "id": str(inv_row[0]),
                    "job_id": str(inv_row[1]),
                    "mode": str(inv_row[2]),
                    "status": str(inv_row[3]),
                    "steps_used": int(inv_row[4]),
                    "tokens_in": int(inv_row[5]),
                    "tokens_out": int(inv_row[6]),
                    "termination_reason": str(inv_row[7]) if inv_row[7] else None,
                    "started_at": str(inv_row[8]),
                    "ended_at": str(inv_row[9]) if inv_row[9] else None,
                }
                if inv_row is not None
                else None
            ),
            "recommendation_summary": (
                {
                    "id": str(rec_row[0]),
                    "status": str(rec_row[1]),
                    "overall_confidence": str(rec_row[2]),
                    "plan_hash": str(rec_row[3]),
                    "rpo_estimate_s": int(rec_row[4]) if rec_row[4] is not None else None,
                    "created_at": str(rec_row[5]),
                }
                if rec_row is not None
                else None
            ),
            "latest_approval": (
                {
                    "id": str(appr_row[0]),
                    "kind": str(appr_row[1]),
                    "status": str(appr_row[2]),
                    "expires_at": str(appr_row[3]),
                    "created_at": str(appr_row[4]),
                }
                if appr_row is not None
                else None
            ),
        }


@router.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    limit: int = Query(default=200, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """Get deterministically ordered incident timeline from persisted DB timestamps."""
    _ensure_incident_exists(session, incident_id)
    timeline = build_incident_timeline(session, incident_id)

    offset = 0
    if cursor is not None:
        if not cursor.isdigit():
            raise AppError(status_code=422, code="E_VALIDATION", message="Invalid cursor.")
        offset = int(cursor)

    page = timeline[offset : offset + limit]
    next_cursor = str(offset + limit) if (offset + limit) < len(timeline) else None
    return {
        "items": [
            {
                "ts": entry.ts,
                "kind": entry.kind,
                "ref_id": entry.ref_id,
                "summary_untrusted": entry.summary_untrusted,
                "tainted": entry.tainted,
                "details": entry.details,
            }
            for entry in page
        ],
        "next_cursor": next_cursor,
    }


@router.get("/incidents/{incident_id}/evidence")
def get_incident_evidence(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    kind: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """List persisted provenance-tagged evidence records for an incident."""
    _ensure_incident_exists(session, incident_id)
    clauses = ["incident_id = :iid"]
    params: dict[str, Any] = {"iid": incident_id, "limit_plus_one": limit + 1}
    if kind:
        clauses.append("kind = :kind")
        params["kind"] = kind
    if cursor is not None:
        clauses.append("id > :cursor")
        params["cursor"] = cursor

    rows = session.execute(
        text(
            f"""
            SELECT id, kind, source, content_json, content_sha256, tainted, created_at
            FROM incident_evidence
            WHERE {" AND ".join(clauses)}
            ORDER BY created_at ASC, id ASC
            LIMIT :limit_plus_one
            """
        ),
        params,
    ).fetchall()
    has_more = len(rows) > limit
    page = rows[:limit]
    items = [
        {
            "id": str(r[0]),
            "kind": str(r[1]),
            "source": str(r[2]),
            "content": json.loads(str(r[3])),
            "sha256": str(r[4]),
            "tainted": bool(r[5]),
            "created_at": str(r[6]),
        }
        for r in page
    ]
    next_cursor = str(items[-1]["id"]) if has_more and items else None
    return {"items": items, "next_cursor": next_cursor}


@router.get("/incidents/{incident_id}/affected-files")
def get_incident_affected_files(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    classification: Literal["directly_affected", "potentially_affected"] | None = Query(
        default=None
    ),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return lineage-reconciled directly and potentially affected file inventory."""
    _ensure_incident_exists(session, incident_id)
    affected = identify_affected_files(session, incident_id)
    filtered = [
        it for it in affected.items if classification is None or it.classification == classification
    ]

    offset = 0
    if cursor is not None:
        if not cursor.isdigit():
            raise AppError(status_code=422, code="E_VALIDATION", message="Invalid cursor.")
        offset = int(cursor)

    page = filtered[offset : offset + limit]
    next_cursor = str(offset + limit) if (offset + limit) < len(filtered) else None
    return {
        "items": [
            {
                "file_id": it.file_id,
                "rel_path_untrusted": it.rel_path_untrusted,
                "current_rel_path_untrusted": it.current_rel_path_untrusted,
                "change_type": it.change_type,
                "classification": it.classification,
                "entropy_before": it.entropy_before,
                "entropy_after": it.entropy_after,
                "sha256_before": it.sha256_before,
                "sha256_after": it.sha256_after,
                "tainted": it.tainted,
                "telemetry_incomplete": it.telemetry_incomplete,
                "missing_fields": list(it.missing_fields),
                "event_ids": list(it.event_ids),
                "rule_ids": list(it.rule_ids),
            }
            for it in page
        ],
        "counts": {
            "directly_affected": affected.directly_affected_count,
            "potentially_affected": affected.potentially_affected_count,
            "total": len(affected.items),
        },
        "telemetry_gaps_present": affected.telemetry_gaps_present,
        "next_cursor": next_cursor,
    }


@router.get("/incidents/{incident_id}/recommendation")
def get_incident_recommendation(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Retrieve latest recovery recommendation, per-file signal items, and uncertainties."""
    _ensure_incident_exists(session, incident_id)
    rec = session.execute(
        text(
            """
            SELECT id, investigation_id, status, overall_confidence,
                   rationale_untrusted, uncertainties_json, plan_json, plan_hash,
                   rpo_estimate_s, created_at
            FROM recovery_recommendations
            WHERE incident_id = :iid
            ORDER BY created_at DESC
            LIMIT 1
            """
        ),
        {"iid": incident_id},
    ).first()
    if rec is None:
        return {
            "recommendation": None,
            "items": [],
            "uncertainties": [],
            "alternates": [],
        }

    rec_id = str(rec[0])
    plan = json.loads(str(rec[6]))
    item_rows = session.execute(
        text(
            """
            SELECT ri.id, ri.file_id, fb.rel_path, ri.snapshot_id, ri.verdict,
                   ri.score, ri.signals_json, ri.accepted_unverified
            FROM recommendation_items ri
            JOIN file_baselines fb ON fb.id = ri.file_id
            WHERE ri.recommendation_id = :rid
            ORDER BY fb.rel_path ASC
            """
        ),
        {"rid": rec_id},
    ).fetchall()
    return {
        "recommendation": {
            "id": rec_id,
            "investigation_id": str(rec[1]) if rec[1] else None,
            "status": str(rec[2]),
            "overall_confidence": str(rec[3]),
            "rationale_untrusted": str(rec[4] or ""),
            "plan_hash": str(rec[7]),
            "rpo_estimate_s": int(rec[8]) if rec[8] is not None else None,
            "created_at": str(rec[9]),
        },
        "items": [
            {
                "id": str(r[0]),
                "file_id": str(r[1]),
                "rel_path_untrusted": sanitize_untrusted_text(str(r[2])).text,
                "snapshot_id": str(r[3]),
                "verdict": str(r[4]),
                "score": float(r[5]),
                "signals": json.loads(str(r[6])),
                "accepted_unverified": bool(r[7]),
            }
            for r in item_rows
        ],
        "uncertainties": json.loads(str(rec[5])),
        "alternates": list(plan.get("alternates", [])),
    }


@router.post("/incidents/{incident_id}/reinvestigate")
def reinvestigate_incident(
    incident_id: str,
    body: ReinvestigateRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Queue an agent or baseline re-investigation job respecting concurrency & caps."""
    _require_ulid(incident_id, "incident_id")

    with state.session_factory() as session:
        with session.begin():
            inc_row = session.execute(
                text("SELECT status, rule_severity FROM incidents WHERE id = :id"),
                {"id": incident_id},
            ).first()
            if inc_row is None:
                raise AppError(status_code=404, code="E_NOT_FOUND", message="Incident not found.")

            cur_status = str(inc_row[0])
            sev = str(inc_row[1])
            if cur_status in ("resolved", "closed_benign"):
                raise AppError(
                    status_code=409,
                    code="E_INVALID_TRANSITION",
                    message=f"Cannot reinvestigate terminal incident in status '{cur_status}'.",
                )
            job_rows = session.execute(
                text("SELECT job_type FROM agent_jobs WHERE incident_id = :iid"),
                {"iid": incident_id},
            ).fetchall()
            reinv_count = sum(1 for r in job_rows if str(r[0]) == "reinvestigate")
            manual_cap = max(MAX_REINVESTIGATIONS, 10)
            if reinv_count >= manual_cap:
                raise AppError(
                    status_code=409,
                    code="E_REINVESTIGATE_CAP",
                    message=f"Maximum {manual_cap} re-investigations reached.",
                )

            try:
                enq = enqueue_investigation_job(
                    session,
                    incident_id=incident_id,
                    job_type="reinvestigate",
                    idempotency_key=f"inv:{incident_id}:manual:{len(job_rows) + 1}",
                    payload={"mode": body.mode, "requested_by": actor},
                )
            except JobEnqueueConflictError as exc:
                raise AppError(
                    status_code=409,
                    code="E_CONFLICT",
                    message=str(exc),
                ) from exc

            if cur_status in ("new", "needs_human"):
                transition_incident_status(session, incident_id=incident_id, target_status="queued")
                cur_status = "queued"

            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="incident.reinvestigate_requested",
                target_type="incident",
                target_id=incident_id,
                details={"job_id": enq.job_id, "mode": body.mode},
            )

    state.sse_hub.publish(
        "agent.job",
        {"job_id": enq.job_id, "incident_id": incident_id, "status": enq.status},
    )
    state.sse_hub.publish(
        "incident.updated",
        {
            "incident_id": incident_id,
            "status": cur_status,
            "severity": sev,
            "analysis_mode": "baseline",
        },
    )
    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return {
        "job_id": enq.job_id,
        "incident_id": incident_id,
        "status": enq.status,
        "mode": body.mode,
    }


@router.post("/incidents/{incident_id}/close")
def close_incident(
    incident_id: str,
    body: CloseIncidentRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, Any]:
    """Manually close or escalate an incident after validating lifecycle transition rules."""
    _require_ulid(incident_id, "incident_id")
    clean_note = sanitize_untrusted_text(body.note, max_len=500).text
    with state.session_factory() as session:
        with session.begin():
            row = session.execute(
                text(
                    "SELECT status, COALESCE(final_severity, rule_severity), analysis_mode "
                    "FROM incidents WHERE id = :id"
                ),
                {"id": incident_id},
            ).first()
            if row is None:
                raise AppError(status_code=404, code="E_NOT_FOUND", message="Incident not found.")
            try:
                transition_incident_status(
                    session, incident_id=incident_id, target_status=body.reason
                )
            except InvalidLifecycleTransitionError as exc:
                raise AppError(
                    status_code=409, code="E_INVALID_TRANSITION", message=str(exc)
                ) from exc

            store_evidence_item(
                session,
                incident_id=incident_id,
                kind="note",
                source="human",
                tainted=False,
                content={"reason": body.reason, "note": clean_note, "actor": actor},
            )
            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="incident.closed",
                target_type="incident",
                target_id=incident_id,
                details={"reason": body.reason, "note": clean_note},
            )
            sev = str(row[1])
            mode = str(row[2])

    state.sse_hub.publish(
        "incident.updated",
        {
            "incident_id": incident_id,
            "status": body.reason,
            "severity": sev,
            "analysis_mode": mode,
        },
    )
    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return {"incident_id": incident_id, "status": body.reason}


@router.get("/incidents/{incident_id}/investigations")
def list_incident_investigations(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """List investigation runs associated with an incident."""
    _ensure_incident_exists(session, incident_id)
    rows = session.execute(
        text(
            """
            SELECT id, job_id, mode, status, provider, model, steps_used,
                   tokens_in, tokens_out, termination_reason, started_at, ended_at
            FROM agent_investigations
            WHERE incident_id = :iid
            ORDER BY started_at DESC, id DESC
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    return {
        "items": [
            {
                "id": str(r[0]),
                "job_id": str(r[1]),
                "mode": str(r[2]),
                "status": str(r[3]),
                "provider": r[4],
                "model": r[5],
                "steps_used": int(r[6]),
                "tokens_in": int(r[7]),
                "tokens_out": int(r[8]),
                "termination_reason": r[9],
                "started_at": str(r[10]),
                "ended_at": r[11],
            }
            for r in rows
        ],
        "next_cursor": None,
    }


@router.get("/investigations/{investigation_id}")
def get_investigation_detail(
    investigation_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Retrieve investigation run detail, persisted state, budget, and contract status."""
    _require_ulid(investigation_id, "investigation_id")
    row = session.execute(
        text(
            """
            SELECT id, incident_id, job_id, mode, status, provider, model, state_json,
                   steps_used, tokens_in, tokens_out, termination_reason, started_at, ended_at
            FROM agent_investigations
            WHERE id = :id
            """
        ),
        {"id": investigation_id},
    ).first()
    if row is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Investigation not found.")

    state_obj = json.loads(str(row[7]))
    return {
        "investigation": {
            "id": str(row[0]),
            "incident_id": str(row[1]),
            "job_id": str(row[2]),
            "mode": str(row[3]),
            "status": str(row[4]),
            "provider": row[5],
            "model": row[6],
            "steps_used": int(row[8]),
            "tokens_in": int(row[9]),
            "tokens_out": int(row[10]),
            "termination_reason": row[11],
            "started_at": str(row[12]),
            "ended_at": row[13],
        },
        "state": state_obj,
        "budget": {
            "steps_used": int(row[8]),
            "tokens_in": int(row[9]),
            "tokens_out": int(row[10]),
        },
        "contract": state_obj.get("contract", {}),
    }


@router.get("/investigations/{investigation_id}/steps")
def list_investigation_steps(
    investigation_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    after_step: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return chronological sanitized agent_tool_calls trace for an investigation."""
    _require_ulid(investigation_id, "investigation_id")
    exists = session.execute(
        text("SELECT id FROM agent_investigations WHERE id = :id"), {"id": investigation_id}
    ).first()
    if exists is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Investigation not found.")

    rows = session.execute(
        text(
            """
            SELECT step, tool_name, args_json, policy_decision, policy_reason, status,
                   error_code, result_json, duration_ms, thought_summary, created_at
            FROM agent_tool_calls
            WHERE investigation_id = :id AND step > :after_step
            ORDER BY step ASC
            """
        ),
        {"id": investigation_id, "after_step": after_step},
    ).fetchall()
    items = []
    for r in rows:
        res_obj = json.loads(str(r[7])) if r[7] else {}
        items.append(
            {
                "step": int(r[0]),
                "tool_name": str(r[1]),
                "args": json.loads(str(r[2])),
                "policy_decision": str(r[3]),
                "policy_reason": r[4],
                "status": str(r[5]),
                "error_code": r[6],
                "result_summary": {
                    "ok": res_obj.get("ok"),
                    "evidence_ids": res_obj.get("evidence_ids", []),
                    "truncated": res_obj.get("truncated", False),
                    "error": res_obj.get("error"),
                },
                "duration_ms": int(r[8] or 0),
                "thought_summary_untrusted": str(r[9] or ""),
                "created_at": str(r[10]),
            }
        )
    return {"items": items, "next_cursor": None}


@router.get("/agent/status")
def get_agent_queue_status(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    state: AppStateDep,
) -> dict[str, Any]:
    """Return persistent agent_jobs queue depth, circuit state, and daily token usage."""
    queued = session.execute(
        text("SELECT COUNT(*) FROM agent_jobs WHERE status = 'queued'")
    ).scalar()
    running = session.execute(
        text("SELECT COUNT(*) FROM agent_jobs WHERE status IN ('leased', 'running')")
    ).scalar()
    dead = session.execute(text("SELECT COUNT(*) FROM agent_jobs WHERE status = 'dead'")).scalar()
    csnap = state.llm_circuit_breaker.snapshot()
    tokens_today = query_daily_tokens_used(session)
    return {
        "queue": {
            "queued": int(queued or 0),
            "running": int(running or 0),
            "dead": int(dead or 0),
        },
        "analysis_mode": state.settings.analysis_mode,
        "worker_mode": "agent_with_baseline_fallback",
        "circuit": {"state": csnap.state, "opens_at": csnap.opens_at},
        "tokens_today": tokens_today,
        "budget_today": state.settings.daily_token_budget,
        "provider": state.settings.llm_provider,
        "model": state.settings.llm_model or None,
    }


@router.get("/llm/status")
def get_llm_status(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    state: AppStateDep,
) -> dict[str, Any]:
    """Return non-secret LLM provider capabilities, circuit breaker state, and token usage."""
    csnap = state.llm_circuit_breaker.snapshot()
    cap = (
        get_ollama_capabilities(state.settings)
        if state.settings.llm_provider == "ollama"
        else get_gemini_capabilities(state.settings)
    )
    return {
        "provider": cap.provider,
        "model": cap.model,
        "configured": cap.configured,
        "supports_function_calling": cap.supports_function_calling,
        "supports_structured_output": cap.supports_structured_output,
        "circuit": csnap.state,
        "opens_at": csnap.opens_at,
        "last_error_class": csnap.last_error_class,
        "tokens_today": query_daily_tokens_used(session),
        "budget_today": state.settings.daily_token_budget,
    }


@router.get("/incidents/{incident_id}/reports")
def list_incident_reports(
    incident_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """List persisted factual report versions for an incident."""
    _ensure_incident_exists(session, incident_id)
    rows = session.execute(
        text(
            """
            SELECT id, version, status, generated_by, facts_sha256, created_at
            FROM reports
            WHERE incident_id = :iid
            ORDER BY version DESC
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    return {
        "items": [
            {
                "id": str(r[0]),
                "version": int(r[1]),
                "status": str(r[2]),
                "generated_by": str(r[3]),
                "facts_sha256": str(r[4]),
                "created_at": str(r[5]),
            }
            for r in rows
        ],
        "next_cursor": None,
    }


@router.get("/reports/{report_id}")
def get_report_detail(
    report_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, Any]:
    """Retrieve factual report JSON, SHA-256 hash, and deterministic markdown narrative."""
    _require_ulid(report_id, "report_id")
    row = session.execute(
        text(
            """
            SELECT id, incident_id, version, status, generated_by,
                   facts_json, facts_sha256, narrative_md, created_at
            FROM reports
            WHERE id = :id
            """
        ),
        {"id": report_id},
    ).first()
    if row is None:
        raise AppError(status_code=404, code="E_NOT_FOUND", message="Report not found.")
    return {
        "id": str(row[0]),
        "incident_id": str(row[1]),
        "version": int(row[2]),
        "status": str(row[3]),
        "generated_by": str(row[4]),
        "facts": json.loads(str(row[5])),
        "facts_sha256": str(row[6]),
        "narrative_md": str(row[7]),
        "created_at": str(row[8]),
    }

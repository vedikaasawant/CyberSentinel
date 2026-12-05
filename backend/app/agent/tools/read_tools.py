from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.agent.policy import (
    verify_event_belongs_to_incident,
    verify_scope_belongs_to_incident,
)
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.schemas import (
    T01StatusInput,
    T02GetIncidentInput,
    T03ListEventsInput,
    T04GetProcessContextInput,
    T05GetFileChangesInput,
    T06GetEndpointHealthInput,
    T07GetAssetContextInput,
    T08GetContextSignalsInput,
    ToolEnvelope,
    ToolErrorDetail,
)
from backend.app.core.sanitize import CMDLINE_TEXT_CAP, DEFAULT_TEXT_CAP, sanitize_untrusted_text
from backend.app.core.time import parse_utc_iso
from backend.app.incidents.evidence import (
    compute_context_signals_for_incident,
    get_asset_context_for_incident,
    get_endpoint_health_for_incident,
    identify_affected_files,
)


def _incident_evidence_ids_by_kind(session: Session, incident_id: str, kind: str) -> list[str]:
    rows = session.execute(
        text(
            "SELECT id FROM incident_evidence WHERE incident_id = :iid AND kind = :k "
            "ORDER BY created_at DESC LIMIT 5"
        ),
        {"iid": incident_id, "k": kind},
    ).fetchall()
    return [str(r[0]) for r in rows]


def handle_t01_status(
    ctx: AgentToolContext,
    _session: Session,
    _args: T01StatusInput,
) -> ToolEnvelope:
    """T01 get_investigation_status (R0): report completion contract + remaining budget."""
    ev = ctx.contract.evaluate()
    return ToolEnvelope(
        ok=True,
        data={
            "contract": ev["contract"],
            "missing": ev["missing"],
            "can_finalize": ev["can_finalize"],
            "budget": ctx.budget.remaining_snapshot(),
        },
        evidence_ids=list(ctx.memory.evidence_ids),
    )


def handle_t02_get_incident(
    ctx: AgentToolContext,
    session: Session,
    _args: T02GetIncidentInput,
) -> ToolEnvelope:
    """T02 get_incident (R0): return sanitized incident details and detections."""
    row = session.execute(
        text(
            """
            SELECT i.id, i.category, i.status, i.rule_severity, i.first_suspicious_at,
                   i.last_event_at, i.detected_at, i.scope_id, e.id, e.criticality
            FROM incidents i
            JOIN endpoints e ON e.id = i.endpoint_id
            WHERE i.id = :iid
            """
        ),
        {"iid": ctx.incident_id},
    ).first()
    if row is None:
        return ToolEnvelope(
            ok=False, error=ToolErrorDetail(code="E_NOT_FOUND", message="Incident not found.")
        )
    if str(row[2]) in ("resolved", "closed_benign"):
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_NOT_FOUND", message="Incident is already closed."),
        )

    dets = session.execute(
        text(
            """
            SELECT id, rule_id, ts, severity, summary
            FROM detections
            WHERE incident_id = :iid
            ORDER BY ts ASC
            """
        ),
        {"iid": ctx.incident_id},
    ).fetchall()
    det_out = []
    for did, rid, dts, dsev, dsum in dets:
        san = sanitize_untrusted_text(str(dsum), max_len=DEFAULT_TEXT_CAP)
        det_out.append(
            {
                "detection_id": str(did),
                "rule_id": str(rid),
                "ts": str(dts),
                "severity": str(dsev),
                "summary_untrusted": san.text,
                "tainted": san.tainted,
            }
        )

    ev_ids = [
        str(r[0])
        for r in session.execute(
            text(
                "SELECT id FROM incident_evidence WHERE incident_id = :iid ORDER BY created_at ASC"
            ),
            {"iid": ctx.incident_id},
        ).fetchall()
    ]
    return ToolEnvelope(
        ok=True,
        data={
            "incident_id": str(row[0]),
            "category": str(row[1]),
            "status": str(row[2]),
            "rule_severity": str(row[3]),
            "first_suspicious_at": str(row[4] or row[6]),
            "last_event_at": str(row[5] or row[6]),
            "detected_at": str(row[6]),
            "scope_id": str(row[7]) if row[7] else None,
            "endpoint": {"id": str(row[8]), "criticality": str(row[9])},
            "detections": det_out,
        },
        evidence_ids=ev_ids,
    )


def handle_t03_list_events(
    ctx: AgentToolContext,
    session: Session,
    args: T03ListEventsInput,
) -> ToolEnvelope:
    """T03 list_events (R0): bounded sanitized telemetry query (window <= 2h)."""
    if args.since and args.until:
        try:
            span = (parse_utc_iso(args.until) - parse_utc_iso(args.since)).total_seconds()
        except ValueError as exc:
            return ToolEnvelope(
                ok=False, error=ToolErrorDetail(code="E_VALIDATION", message=str(exc))
            )
        if span < 0 or span > 7200:
            return ToolEnvelope(
                ok=False,
                error=ToolErrorDetail(
                    code="E_VALIDATION", message="Event query window must be between 0s and 2h."
                ),
            )

    inc = session.execute(
        text("SELECT endpoint_id FROM incidents WHERE id = :iid"), {"iid": ctx.incident_id}
    ).first()
    if inc is None:
        return ToolEnvelope(
            ok=False, error=ToolErrorDetail(code="E_NOT_FOUND", message="Incident not found.")
        )
    ep_id = str(inc[0])

    clauses = ["endpoint_id = :ep"]
    params: dict[str, Any] = {"ep": ep_id, "lim": args.limit + 1}
    type_map = {
        "file": ("file_create", "file_modify", "file_delete", "file_rename"),
        "process": ("process_start", "process_end"),
        "heartbeat": ("heartbeat",),
        "backup": ("backup_event",),
        "collector": ("collector_status",),
    }
    if args.kind != "all":
        tlist = type_map[args.kind]
        phs = ", ".join(f":t{i}" for i in range(len(tlist)))
        clauses.append(f"type IN ({phs})")
        for i, tv in enumerate(tlist):
            params[f"t{i}"] = tv
    if args.since:
        clauses.append("ts >= :since")
        params["since"] = args.since
    if args.until:
        clauses.append("ts <= :until")
        params["until"] = args.until
    if args.cursor and args.cursor.isdigit():
        clauses.append("id > :cur")
        params["cur"] = int(args.cursor)

    rows = session.execute(
        text(
            f"""
            SELECT id, ts, type, payload_json, tainted
            FROM telemetry_events
            WHERE {" AND ".join(clauses)}
            ORDER BY id ASC
            LIMIT :lim
            """
        ),
        params,
    ).fetchall()
    truncated = len(rows) > args.limit
    page = rows[: args.limit]
    counts_by_type: dict[str, int] = {}
    events_out = []
    for eid, ts, ev_type, pj, ev_taint in page:
        et = str(ev_type)
        counts_by_type[et] = counts_by_type.get(et, 0) + 1
        p = json.loads(str(pj))
        raw_desc = (
            p.get("rel_path_untrusted")
            or p.get("new_rel_path_untrusted")
            or p.get("name_untrusted")
            or p.get("status")
            or et
        )
        san = sanitize_untrusted_text(f"{et}: {raw_desc}", max_len=DEFAULT_TEXT_CAP)
        events_out.append(
            {
                "event_id": int(eid),
                "ts": str(ts),
                "type": et,
                "summary_untrusted": san.text,
                "tainted": bool(ev_taint) or san.tainted,
            }
        )
    next_cur = str(events_out[-1]["event_id"]) if truncated and events_out else None
    return ToolEnvelope(
        ok=True,
        data={"events": events_out, "counts_by_type": counts_by_type, "next_cursor": next_cur},
        truncated=truncated,
    )


def handle_t04_get_process_context(
    ctx: AgentToolContext,
    session: Session,
    args: T04GetProcessContextInput,
) -> ToolEnvelope:
    """T04 get_process_context (R0): inspect process telemetry on incident endpoint only."""
    chk = verify_event_belongs_to_incident(
        session, incident_id=ctx.incident_id, event_id=args.event_id
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_POLICY_DENIED", message=chk.reason or "Event out of scope."
            ),
        )

    row = session.execute(
        text(
            "SELECT endpoint_id, ts, type, payload_json, tainted "
            "FROM telemetry_events WHERE id = :id"
        ),
        {"id": args.event_id},
    ).first()
    if row is None or str(row[2]) != "process_start":
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_NOT_FOUND", message="Process start event not found."),
        )
    p = json.loads(str(row[3]))
    pid = p.get("pid")
    name_s = sanitize_untrusted_text(p.get("name_untrusted"), max_len=DEFAULT_TEXT_CAP)
    cmd_s = sanitize_untrusted_text(p.get("cmdline_untrusted"), max_len=CMDLINE_TEXT_CAP)
    par_s = sanitize_untrusted_text(p.get("parent_name_untrusted"), max_len=DEFAULT_TEXT_CAP)

    # Children capped at 20
    child_rows = session.execute(
        text(
            """
            SELECT id, ts, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :ep AND type = 'process_start' AND id > :id
            ORDER BY id ASC
            LIMIT 20
            """
        ),
        {"ep": str(row[0]), "id": args.event_id},
    ).fetchall()
    children = []
    for cid, cts, cpj, ct in child_rows:
        cp = json.loads(str(cpj))
        if pid is not None and cp.get("ppid") != pid:
            continue
        cn = sanitize_untrusted_text(cp.get("name_untrusted"), max_len=DEFAULT_TEXT_CAP)
        children.append(
            {
                "event_id": int(cid),
                "ts": str(cts),
                "name_untrusted": cn.text,
                "tainted": bool(ct) or cn.tainted,
            }
        )

    ev_ids = _incident_evidence_ids_by_kind(session, ctx.incident_id, "process")
    return ToolEnvelope(
        ok=True,
        data={
            "process": {
                "event_id": args.event_id,
                "pid": pid,
                "name_untrusted": name_s.text,
                "cmdline_untrusted": cmd_s.text,
                "parent_name_untrusted": par_s.text,
                "started_at": p.get("started_at") or str(row[1]),
                "tainted": bool(row[4]) or name_s.tainted or cmd_s.tainted or par_s.tainted,
                "attribution_status": "temporal_correlation_only_no_kernel_pid_attribution",
            },
            "children": children[:20],
        },
        evidence_ids=ev_ids,
    )


def handle_t05_get_file_changes(
    ctx: AgentToolContext,
    session: Session,
    args: T05GetFileChangesInput,
) -> ToolEnvelope:
    """T05 get_file_changes (R0): affected files & change aggregates in incident scope."""
    aff = identify_affected_files(session, ctx.incident_id)
    ctx.contract.affected_files_retrieved = True

    filtered = [
        it for it in aff.items if args.change_type is None or it.change_type == args.change_type
    ]
    offset = int(args.cursor) if (args.cursor and args.cursor.isdigit()) else 0
    page = filtered[offset : offset + args.limit]
    truncated = (offset + args.limit) < len(filtered)

    agg = {"renamed": 0, "entropy_spiked": 0, "modified": 0, "created": 0, "deleted": 0}
    for it in aff.items:
        if "renamed" in it.change_type:
            agg["renamed"] += 1
        if "modified" in it.change_type:
            agg["modified"] += 1
        if it.change_type == "created":
            agg["created"] += 1
        if it.change_type == "deleted":
            agg["deleted"] += 1
        if (
            it.entropy_before is not None
            and it.entropy_after is not None
            and (it.entropy_after - it.entropy_before) >= 1.5
        ):
            agg["entropy_spiked"] += 1

    ev_ids = _incident_evidence_ids_by_kind(session, ctx.incident_id, "file_change")
    return ToolEnvelope(
        ok=True,
        data={
            "total": len(filtered),
            "directly_affected_count": aff.directly_affected_count,
            "potentially_affected_count": aff.potentially_affected_count,
            "aggregates": agg,
            "files": [
                {
                    "file_id": it.file_id,
                    "rel_path_untrusted": it.rel_path_untrusted,
                    "current_rel_path_untrusted": it.current_rel_path_untrusted,
                    "change_type": it.change_type,
                    "classification": it.classification,
                    "entropy_before": it.entropy_before,
                    "entropy_after": it.entropy_after,
                    "tainted": it.tainted,
                    "telemetry_incomplete": it.telemetry_incomplete,
                    "ts": it.last_ts,
                }
                for it in page
            ],
            "next_cursor": str(offset + args.limit) if truncated else None,
        },
        evidence_ids=ev_ids,
        truncated=truncated,
    )


def handle_t06_get_endpoint_health(
    ctx: AgentToolContext,
    session: Session,
    args: T06GetEndpointHealthInput,
) -> ToolEnvelope:
    """T06 get_endpoint_health (R0): heartbeat continuity & gap counts."""
    health = get_endpoint_health_for_incident(session, ctx.incident_id, window_min=args.window_min)
    ev_ids = _incident_evidence_ids_by_kind(session, ctx.incident_id, "heartbeat_gap")
    return ToolEnvelope(ok=True, data=health, evidence_ids=ev_ids)


def handle_t07_get_asset_context(
    ctx: AgentToolContext,
    session: Session,
    args: T07GetAssetContextInput,
) -> ToolEnvelope:
    """T07 get_asset_context (R0): scope criticality and backup coverage."""
    chk = verify_scope_belongs_to_incident(
        session, incident_id=ctx.incident_id, scope_id=args.scope_id
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_POLICY_DENIED", message=chk.reason or "Scope mismatch."),
        )
    data = get_asset_context_for_incident(session, ctx.incident_id)
    ev_ids = _incident_evidence_ids_by_kind(session, ctx.incident_id, "backup_state")
    return ToolEnvelope(ok=True, data=data, evidence_ids=ev_ids)


def handle_t08_get_context_signals(
    ctx: AgentToolContext,
    session: Session,
    _args: T08GetContextSignalsInput,
) -> ToolEnvelope:
    """T08 get_context_signals (R0): compute pure deterministic benign-vs-attack context."""
    data = compute_context_signals_for_incident(session, ctx.incident_id)
    ctx.contract.benign_hypothesis_tested = True
    ev_ids = _incident_evidence_ids_by_kind(session, ctx.incident_id, "context_signals")
    return ToolEnvelope(ok=True, data=data, evidence_ids=ev_ids)

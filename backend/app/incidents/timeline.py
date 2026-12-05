from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.sanitize import DEFAULT_TEXT_CAP, sanitize_untrusted_text
from backend.app.core.time import format_utc_iso, parse_utc_iso

# Deterministic tie-breaker priority for events sharing an identical timestamp
_KIND_PRIORITY: dict[str, int] = {
    "telemetry.file": 10,
    "telemetry.process": 15,
    "telemetry.collector": 20,
    "detection": 30,
    "incident.created": 40,
    "incident.audit": 45,
    "evidence": 50,
    "backup.job": 60,
    "backup.snapshot": 65,
    "backup.verification": 68,
    "investigation.job": 70,
    "investigation.run": 75,
    "recommendation": 80,
    "approval": 85,
    "restoration": 90,
}


@dataclass(frozen=True, slots=True)
class TimelineEntry:
    """Single chronological event in an incident's reconstructed timeline."""

    ts: str
    kind: str
    ref_id: str
    summary_untrusted: str
    tainted: bool
    details: dict[str, Any]


def build_incident_timeline(session: Session, incident_id: str) -> list[TimelineEntry]:
    """Assemble a deterministically ordered timeline from genuine persisted DB timestamps."""
    inc = session.execute(
        text(
            """
            SELECT endpoint_id, scope_id, title, category, status, rule_severity,
                   first_suspicious_at, last_event_at, detected_at, resolved_at, created_at
            FROM incidents
            WHERE id = :id
            """
        ),
        {"id": incident_id},
    ).first()
    if inc is None:
        raise ValueError(f"Incident '{incident_id}' not found.")

    ep_id = str(inc[0])
    scope_id = str(inc[1]) if inc[1] else None
    title = str(inc[2])
    category = str(inc[3])
    rule_sev = str(inc[5])
    first_ts = str(inc[6] or inc[8])
    last_ts = str(inc[7] or inc[8])
    det_at = str(inc[8])
    resolved_at = str(inc[9]) if inc[9] else None

    entries: list[TimelineEntry] = []

    win_since = format_utc_iso(parse_utc_iso(first_ts) - timedelta(seconds=15))
    win_until = format_utc_iso(parse_utc_iso(last_ts) + timedelta(seconds=30))

    # 1. Relevant telemetry events (file activity, processes, collector status, backup events)
    det_rows = session.execute(
        text(
            "SELECT id, rule_id, ts, severity, summary, event_ids_json "
            "FROM detections WHERE incident_id = :iid"
        ),
        {"iid": incident_id},
    ).fetchall()
    det_event_ids: set[int] = set()
    for _, _, _, _, _, evj in det_rows:
        det_event_ids.update(int(x) for x in json.loads(str(evj)))

    tel_rows = session.execute(
        text(
            """
            SELECT id, ts, type, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :ep
              AND type != 'heartbeat'
              AND ((ts >= :since AND ts <= :until) OR id IN (SELECT value FROM json_each(:det_ids)))
            ORDER BY ts ASC, seq ASC, id ASC
            LIMIT 200
            """
        ),
        {
            "ep": ep_id,
            "since": win_since,
            "until": win_until,
            "det_ids": json.dumps(sorted(det_event_ids)),
        },
    ).fetchall()
    for ev_id, ts, ev_type, pj, ev_taint in tel_rows:
        p = json.loads(str(pj))
        ev_type_s = str(ev_type)
        if ev_type_s.startswith("file_"):
            kind = "telemetry.file"
            raw_target = (
                p.get("rel_path_untrusted")
                or p.get("new_rel_path_untrusted")
                or p.get("old_rel_path_untrusted")
                or ""
            )
            summary_raw = f"{ev_type_s}: {raw_target}"
        elif ev_type_s.startswith("process_"):
            kind = "telemetry.process"
            summary_raw = f"{ev_type_s}: {p.get('name_untrusted', '')}"
        else:
            kind = "telemetry.collector"
            summary_raw = f"{ev_type_s}: {p.get('status', p.get('reason', ''))}"

        san = sanitize_untrusted_text(summary_raw, max_len=DEFAULT_TEXT_CAP)
        entries.append(
            TimelineEntry(
                ts=str(ts),
                kind=kind,
                ref_id=str(ev_id),
                summary_untrusted=san.text,
                tainted=bool(ev_taint) or san.tainted,
                details={"event_type": ev_type_s},
            )
        )

    # 2. Detections attached to incident
    for det_id, rule_id, d_ts, d_sev, d_sum, _ in det_rows:
        san = sanitize_untrusted_text(f"[{rule_id}/{d_sev}] {d_sum}", max_len=200)
        entries.append(
            TimelineEntry(
                ts=str(d_ts),
                kind="detection",
                ref_id=str(det_id),
                summary_untrusted=san.text,
                tainted=san.tainted,
                details={"rule_id": str(rule_id), "severity": str(d_sev)},
            )
        )

    # 3. Incident creation & resolved milestones
    entries.append(
        TimelineEntry(
            ts=det_at,
            kind="incident.created",
            ref_id=incident_id,
            summary_untrusted=(
                f"Incident created ({category}, rule severity {rule_sev}): {title[:120]}"
            ),
            tainted=False,
            details={"category": category, "rule_severity": rule_sev},
        )
    )
    if resolved_at:
        entries.append(
            TimelineEntry(
                ts=resolved_at,
                kind="incident.audit",
                ref_id=incident_id,
                summary_untrusted="Incident reached terminal closure state.",
                tainted=False,
                details={"status": str(inc[4])},
            )
        )

    # 4. Audit logs targeting this incident (severity escalation, manual close, etc.)
    audit_rows = session.execute(
        text(
            """
            SELECT id, ts, actor, action, details_json
            FROM audit_logs
            WHERE target_type = 'incident' AND target_id = :iid
            ORDER BY id ASC
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    for aid, ats, actor, action, details_j in audit_rows:
        if action == "incident.created":
            continue
        entries.append(
            TimelineEntry(
                ts=str(ats),
                kind="incident.audit",
                ref_id=str(aid),
                summary_untrusted=f"{action} by {actor}",
                tainted=False,
                details=json.loads(str(details_j)),
            )
        )

    # 5. Evidence collection milestones
    ev_rows = session.execute(
        text(
            """
            SELECT id, kind, source, tainted, created_at
            FROM incident_evidence
            WHERE incident_id = :iid
            ORDER BY created_at ASC, id ASC
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    for eid, ekind, esrc, etaint, ect in ev_rows:
        entries.append(
            TimelineEntry(
                ts=str(ect),
                kind="evidence",
                ref_id=str(eid),
                summary_untrusted=f"Evidence collected: {ekind} (source={esrc})",
                tainted=bool(etaint),
                details={"evidence_kind": str(ekind), "source": str(esrc)},
            )
        )

    # 6. Scope backup events & verifications near/after incident window
    if scope_id:
        bkp_since = format_utc_iso(parse_utc_iso(first_ts) - timedelta(minutes=60))
        snap_rows = session.execute(
            text(
                """
                SELECT id, started_at, completed_at, status, integrity_status
                FROM backup_snapshots
                WHERE scope_id = :sid AND started_at >= :since
                ORDER BY started_at ASC, id ASC
                LIMIT 30
                """
            ),
            {"sid": scope_id, "since": bkp_since},
        ).fetchall()
        for sid, st_at, comp_at, s_st, int_st in snap_rows:
            entries.append(
                TimelineEntry(
                    ts=str(comp_at or st_at),
                    kind="backup.snapshot",
                    ref_id=str(sid),
                    summary_untrusted=f"Snapshot {s_st} ({int_st})",
                    tainted=False,
                    details={"status": str(s_st), "integrity_status": str(int_st)},
                )
            )
        ver_rows = session.execute(
            text(
                """
                SELECT sv.id, sv.snapshot_id, sv.depth, sv.result, sv.finished_at
                FROM snapshot_verifications sv
                JOIN backup_snapshots bs ON bs.id = sv.snapshot_id
                WHERE bs.scope_id = :sid AND sv.finished_at >= :since
                ORDER BY sv.finished_at ASC, sv.id ASC
                LIMIT 30
                """
            ),
            {"sid": scope_id, "since": bkp_since},
        ).fetchall()
        for vid, sid, depth, vres, vfin in ver_rows:
            entries.append(
                TimelineEntry(
                    ts=str(vfin),
                    kind="backup.verification",
                    ref_id=str(vid),
                    summary_untrusted=(
                        f"Verification ({depth}) for snapshot {str(sid)[:10]}...: {vres}"
                    ),
                    tainted=False,
                    details={"snapshot_id": str(sid), "depth": str(depth), "result": str(vres)},
                )
            )

    # 7. Investigation jobs, runs, recommendations, approvals, restorations
    for jid, jtype, jstatus, jct in session.execute(
        text("SELECT id, job_type, status, created_at FROM agent_jobs WHERE incident_id = :iid"),
        {"iid": incident_id},
    ).fetchall():
        entries.append(
            TimelineEntry(
                ts=str(jct),
                kind="investigation.job",
                ref_id=str(jid),
                summary_untrusted=f"Investigation job '{jtype}' enqueued (status={jstatus})",
                tainted=False,
                details={"job_type": str(jtype), "status": str(jstatus)},
            )
        )

    for inv_id, mode, istatus, st_at, end_at in session.execute(
        text(
            """
            SELECT id, mode, status, started_at, ended_at
            FROM agent_investigations
            WHERE incident_id = :iid
            """
        ),
        {"iid": incident_id},
    ).fetchall():
        entries.append(
            TimelineEntry(
                ts=str(st_at),
                kind="investigation.run",
                ref_id=str(inv_id),
                summary_untrusted=f"{mode.capitalize()} investigation started",
                tainted=False,
                details={"mode": str(mode), "status": str(istatus)},
            )
        )
        if end_at:
            entries.append(
                TimelineEntry(
                    ts=str(end_at),
                    kind="investigation.run",
                    ref_id=str(inv_id),
                    summary_untrusted=f"{mode.capitalize()} investigation {istatus}",
                    tainted=False,
                    details={"mode": str(mode), "status": str(istatus)},
                )
            )

    for rec_id, rconf, rct in session.execute(
        text(
            "SELECT id, overall_confidence, created_at "
            "FROM recovery_recommendations WHERE incident_id = :iid"
        ),
        {"iid": incident_id},
    ).fetchall():
        entries.append(
            TimelineEntry(
                ts=str(rct),
                kind="recommendation",
                ref_id=str(rec_id),
                summary_untrusted=f"Recovery recommendation proposed (confidence={rconf})",
                tainted=False,
                details={"overall_confidence": str(rconf)},
            )
        )

    for aid, akind, ast, act in session.execute(
        text("SELECT id, kind, status, created_at FROM approval_requests WHERE incident_id = :iid"),
        {"iid": incident_id},
    ).fetchall():
        entries.append(
            TimelineEntry(
                ts=str(act),
                kind="approval",
                ref_id=str(aid),
                summary_untrusted=f"Approval request ({akind}) status={ast}",
                tainted=False,
                details={"kind": str(akind), "status": str(ast)},
            )
        )

    entries.sort(
        key=lambda e: (
            parse_utc_iso(e.ts),
            _KIND_PRIORITY.get(e.kind, 99),
            e.ref_id,
        )
    )
    return entries

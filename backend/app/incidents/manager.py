from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.audit import append_audit_entry
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso, parse_utc_iso, utc_now_iso
from backend.app.detect.rules.base import RuleConfig
from backend.app.detect.severity import SEVERITY_ORDER
from backend.app.incidents.dedupe import (
    build_incident_dedupe_key,
    category_for_rule,
    compatible_categories_for_group,
    correlation_group_for_family,
)
from backend.app.incidents.severity import (
    CLOSED_INCIDENT_STATUSES,
    compute_correlated_severity,
    validate_incident_transition,
)

MAX_REINVESTIGATIONS = 3
REINVESTIGATE_DEBOUNCE_S = 20.0
INVESTIGATE_SEVERITIES = frozenset({"medium", "high", "critical"})


@dataclass(frozen=True, slots=True)
class CorrelatedIncidentUpdate:
    """Summary of an incident created or updated during detection correlation."""

    incident_id: str
    detection_id: str
    created_new: bool
    status: str
    severity: str
    analysis_mode: str
    enqueued_job_id: str | None


@dataclass(frozen=True, slots=True)
class CorrelationBatchResult:
    """Outputs emitted after correlating persisted detections in a transaction."""

    detection_incident_map: dict[str, str]
    updates: tuple[CorrelatedIncidentUpdate, ...]
    sse_events: tuple[tuple[str, dict[str, Any]], ...]


def _resolve_scope_id(session: Session, endpoint_id: str) -> str | None:
    row = session.execute(
        text("SELECT id FROM protected_scopes WHERE endpoint_id = :ep_id ORDER BY id ASC LIMIT 1"),
        {"ep_id": endpoint_id},
    ).first()
    return str(row[0]) if row is not None else None


def _incident_earliest_event_ts(
    session: Session,
    event_ids: tuple[int, ...],
    fallback_ts: str,
) -> str:
    if not event_ids:
        return fallback_ts
    placeholders = ", ".join(f":e{i}" for i in range(len(event_ids)))
    params = {f"e{i}": eid for i, eid in enumerate(event_ids)}
    row = session.execute(
        text(
            f"SELECT MIN(ts) FROM telemetry_events "
            f"WHERE id IN ({placeholders}) AND type != 'heartbeat'"
        ),
        params,
    ).first()
    if row is not None and row[0]:
        return str(row[0])
    return fallback_ts


def _incident_title(category: str, rule_ids: list[str]) -> str:
    rules_label = ", ".join(sorted(set(rule_ids)))
    prefix_map = {
        "ransomware_like": "Suspicious file activity",
        "recovery_inhibition": "Recovery inhibition and attack activity",
        "telemetry_gap": "Endpoint collector heartbeat gap",
        "backup_fault": "Backup or verification health failure",
        "benign_bulk_change": "Bulk file activity",
    }
    prefix = prefix_map.get(category, "Security incident")
    return f"{prefix} ({rules_label})" if rules_label else prefix


def _existing_families_for_incident(
    session: Session, incident_id: str
) -> tuple[set[str], list[str]]:
    rows = session.execute(
        text(
            """
            SELECT DISTINCT d.rule_id, dr.family
            FROM detections d
            JOIN detection_rules dr ON dr.id = d.rule_id
            WHERE d.incident_id = :iid
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    return {str(r[1]) for r in rows}, [str(r[0]) for r in rows]


def _enqueue_job_in_tx(
    session: Session,
    *,
    incident_id: str,
    job_type: str,
    trigger_seq: int,
    now_iso: str,
    run_after_iso: str | None = None,
    payload: dict[str, Any] | None = None,
) -> str | None:
    """Atomically enqueue an investigation job inside caller transaction with idempotency."""
    idem_key = f"inv:{incident_id}:{trigger_seq}"
    existing_idem = session.execute(
        text("SELECT id FROM agent_jobs WHERE idempotency_key = :ik LIMIT 1"),
        {"ik": idem_key},
    ).first()
    if existing_idem is not None:
        return None

    active = session.execute(
        text(
            """
            SELECT id FROM agent_jobs
            WHERE incident_id = :iid AND status IN ('queued', 'leased', 'running')
            LIMIT 1
            """
        ),
        {"iid": incident_id},
    ).first()
    if active is not None:
        return None

    job_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO agent_jobs (
              id, incident_id, job_type, status, idempotency_key,
              attempts, max_attempts, lease_until, run_after, payload_json,
              last_error, created_at, updated_at
            )
            VALUES (
              :id, :iid, :jtype, 'queued', :ik,
              0, 3, NULL, :run_after, :pj,
              NULL, :now, :now
            )
            """
        ),
        {
            "id": job_id,
            "iid": incident_id,
            "jtype": job_type,
            "ik": idem_key,
            "run_after": run_after_iso or now_iso,
            "now": now_iso,
            "pj": json.dumps(payload or {}),
        },
    )
    return job_id


def _find_open_incident(
    session: Session,
    *,
    endpoint_id: str,
    scope_id: str | None,
    correlation_group: str,
    dedupe_key: str,
) -> tuple[str, str, str, str, str, str | None, str | None, str] | None:
    select_cols = (
        "SELECT id, category, status, rule_severity, analysis_mode, "
        "first_suspicious_at, last_event_at, dedupe_key "
        "FROM incidents "
    )
    row = session.execute(
        text(
            select_cols + "WHERE dedupe_key = :dk "
            "AND status NOT IN ('resolved', 'closed_benign', 'needs_human') LIMIT 1"
        ),
        {"dk": dedupe_key},
    ).first()
    if row is not None:
        return (
            str(row[0]),
            str(row[1]),
            str(row[2]),
            str(row[3]),
            str(row[4]),
            str(row[5]) if row[5] else None,
            str(row[6]) if row[6] else None,
            str(row[7]),
        )

    cats = compatible_categories_for_group(correlation_group)
    cat_phs = ", ".join(f":c{i}" for i in range(len(cats)))
    params: dict[str, Any] = {
        "ep_id": endpoint_id,
        **{f"c{i}": c for i, c in enumerate(cats)},
    }
    scope_clause = "scope_id = :sc_id" if scope_id is not None else "scope_id IS NULL"
    if scope_id is not None:
        params["sc_id"] = scope_id

    row2 = session.execute(
        text(
            select_cols + f"WHERE endpoint_id = :ep_id AND {scope_clause} "
            f"AND category IN ({cat_phs}) "
            "AND status NOT IN ('resolved', 'closed_benign', 'needs_human') "
            "ORDER BY detected_at DESC LIMIT 1"
        ),
        params,
    ).first()
    if row2 is None:
        return None
    return (
        str(row2[0]),
        str(row2[1]),
        str(row2[2]),
        str(row2[3]),
        str(row2[4]),
        str(row2[5]) if row2[5] else None,
        str(row2[6]) if row2[6] else None,
        str(row2[7]),
    )


def correlate_detections_in_tx(
    session: Session,
    *,
    detections: list[dict[str, Any]],
    rules: dict[str, RuleConfig],
) -> CorrelationBatchResult:
    """Correlate newly persisted detections into open incidents inside caller transaction."""
    if not detections:
        return CorrelationBatchResult({}, (), ())

    det_inc_map: dict[str, str] = {}
    updates: list[CorrelatedIncidentUpdate] = []
    sse_events: list[tuple[str, dict[str, Any]]] = []
    now_iso = utc_now_iso()

    for det in detections:
        det_id = str(det["id"])
        rule_id = str(det["rule_id"])
        endpoint_id = str(det["endpoint_id"])
        det_ts = str(det["ts"])
        det_sev = str(det["severity"])
        event_ids = tuple(int(x) for x in det.get("event_ids", ()))

        rule = rules.get(rule_id)
        family = rule.family if rule is not None else "file_activity"
        rule_floor = rule.severity_floor if rule is not None else det_sev
        if (
            family == "injection_marker"
            and SEVERITY_ORDER.get(det_sev, 0) < SEVERITY_ORDER["medium"]
        ):
            continue

        scope_id = _resolve_scope_id(session, endpoint_id)
        corr_group = correlation_group_for_family(family)
        dedupe_key = build_incident_dedupe_key(
            endpoint_id=endpoint_id,
            scope_id=scope_id,
            correlation_group=corr_group,
            ts_iso=det_ts,
        )
        earliest_ev_ts = _incident_earliest_event_ts(session, event_ids, det_ts)
        open_row = _find_open_incident(
            session,
            endpoint_id=endpoint_id,
            scope_id=scope_id,
            correlation_group=corr_group,
            dedupe_key=dedupe_key,
        )

        created_new = False
        enqueued_job_id: str | None = None

        if open_row is None:
            inc_id = new_ulid()
            cat = category_for_rule(rule_id, family)
            init_sev = compute_correlated_severity(
                current_severity=None,
                new_detection_severity=det_sev,
                rule_id=rule_id,
                rule_floor=rule_floor,
                distinct_families={family},
            )
            title = _incident_title(cat, [rule_id])
            try:
                with session.begin_nested():
                    session.execute(
                        text(
                            """
                            INSERT INTO incidents (
                              id, endpoint_id, scope_id, title, category, status,
                              rule_severity, final_severity, confidence, analysis_mode,
                              dedupe_key, first_suspicious_at, last_event_at,
                              detected_at, resolved_at, assessment_json, created_at
                            )
                            VALUES (
                              :id, :ep, :sc, :title, :cat, 'new',
                              :sev, :sev, NULL, 'pending',
                              :dk, :first_ts, :last_ts,
                              :det_ts, NULL, NULL, :now
                            )
                            """
                        ),
                        {
                            "id": inc_id,
                            "ep": endpoint_id,
                            "sc": scope_id,
                            "title": title,
                            "cat": cat,
                            "sev": init_sev,
                            "dk": dedupe_key,
                            "first_ts": earliest_ev_ts,
                            "last_ts": det_ts,
                            "det_ts": det_ts,
                            "now": now_iso,
                        },
                    )
                created_new = True
                current_status = "new"
                current_sev = init_sev
                current_mode = "pending"
            except IntegrityError:
                open_row = _find_open_incident(
                    session,
                    endpoint_id=endpoint_id,
                    scope_id=scope_id,
                    correlation_group=corr_group,
                    dedupe_key=dedupe_key,
                )
                if open_row is None:
                    raise

        if created_new:
            session.execute(
                text("UPDATE detections SET incident_id = :iid WHERE id = :did"),
                {"iid": inc_id, "did": det_id},
            )
            append_audit_entry(
                session,
                actor="detector",
                actor_type="system",
                action="incident.created",
                target_type="incident",
                target_id=inc_id,
                details={"rule_id": rule_id, "severity": current_sev, "dedupe_key": dedupe_key},
            )
            if current_sev in INVESTIGATE_SEVERITIES:
                run_after_iso = (
                    format_utc_iso(parse_utc_iso(now_iso) + timedelta(seconds=2))
                    if corr_group == "endpoint_activity"
                    else now_iso
                )
                enqueued_job_id = _enqueue_job_in_tx(
                    session,
                    incident_id=inc_id,
                    job_type="investigate",
                    trigger_seq=1,
                    now_iso=now_iso,
                    run_after_iso=run_after_iso,
                    payload={"trigger_rule": rule_id},
                )
                if enqueued_job_id is not None:
                    validate_incident_transition(current_status, "queued")
                    current_status = "queued"
                    session.execute(
                        text("UPDATE incidents SET status = 'queued' WHERE id = :id"),
                        {"id": inc_id},
                    )
                    sse_events.append(
                        (
                            "agent.job",
                            {"job_id": enqueued_job_id, "incident_id": inc_id, "status": "queued"},
                        )
                    )

            sse_events.append(
                (
                    "incident.created",
                    {
                        "incident_id": inc_id,
                        "status": current_status,
                        "severity": current_sev,
                        "analysis_mode": current_mode,
                    },
                )
            )
        else:
            assert open_row is not None
            (
                inc_id,
                old_cat,
                current_status,
                old_sev,
                current_mode,
                old_first_ts,
                old_last_ts,
                _,
            ) = open_row
            old_families, old_rules = _existing_families_for_incident(session, inc_id)
            new_family_added = family not in old_families
            all_families = old_families | {family}
            new_sev = compute_correlated_severity(
                current_severity=old_sev,
                new_detection_severity=det_sev,
                rule_id=rule_id,
                rule_floor=rule_floor,
                distinct_families=all_families,
            )
            sev_raised = SEVERITY_ORDER.get(new_sev, 0) > SEVERITY_ORDER.get(old_sev, 0)
            new_cat = "recovery_inhibition" if "recovery_inhibition" in all_families else old_cat
            new_title = _incident_title(new_cat, [*old_rules, rule_id])
            first_ts = min(old_first_ts, earliest_ev_ts) if old_first_ts else earliest_ev_ts
            last_ts = max(old_last_ts, det_ts) if old_last_ts else det_ts

            session.execute(
                text("UPDATE detections SET incident_id = :iid WHERE id = :did"),
                {"iid": inc_id, "did": det_id},
            )
            session.execute(
                text(
                    """
                    UPDATE incidents
                    SET category = :cat,
                        title = :title,
                        rule_severity = :sev,
                        final_severity = COALESCE(:final_sev, final_severity),
                        first_suspicious_at = :first_ts,
                        last_event_at = :last_ts
                    WHERE id = :iid
                    """
                ),
                {
                    "cat": new_cat,
                    "title": new_title,
                    "sev": new_sev,
                    "final_sev": new_sev if sev_raised else None,
                    "first_ts": first_ts,
                    "last_ts": last_ts,
                    "iid": inc_id,
                },
            )
            if sev_raised:
                append_audit_entry(
                    session,
                    actor="detector",
                    actor_type="system",
                    action="incident.severity_escalated",
                    target_type="incident",
                    target_id=inc_id,
                    details={"from": old_sev, "to": new_sev, "rule_id": rule_id},
                )

            if sev_raised or new_family_added:
                job_rows = session.execute(
                    text(
                        """
                        SELECT job_type, created_at
                        FROM agent_jobs
                        WHERE incident_id = :iid
                        ORDER BY created_at DESC
                        """
                    ),
                    {"iid": inc_id},
                ).fetchall()
                total_jobs = len(job_rows)
                reinv_count = sum(1 for r in job_rows if str(r[0]) == "reinvestigate")
                debounce_ok = True
                if job_rows:
                    last_job_dt: datetime = parse_utc_iso(str(job_rows[0][1]))
                    now_dt = parse_utc_iso(now_iso)
                    if (now_dt - last_job_dt).total_seconds() < REINVESTIGATE_DEBOUNCE_S:
                        debounce_ok = False
                if (
                    debounce_ok
                    and reinv_count < MAX_REINVESTIGATIONS
                    and current_status not in CLOSED_INCIDENT_STATUSES
                ):
                    enqueued_job_id = _enqueue_job_in_tx(
                        session,
                        incident_id=inc_id,
                        job_type="reinvestigate",
                        trigger_seq=total_jobs + 1,
                        now_iso=now_iso,
                        payload={"trigger_rule": rule_id, "reason": "severity_or_family_update"},
                    )
                    if enqueued_job_id is not None:
                        sse_events.append(
                            (
                                "agent.job",
                                {
                                    "job_id": enqueued_job_id,
                                    "incident_id": inc_id,
                                    "status": "queued",
                                },
                            )
                        )

            current_sev = new_sev
            sse_events.append(
                (
                    "incident.updated",
                    {
                        "incident_id": inc_id,
                        "status": current_status,
                        "severity": current_sev,
                        "analysis_mode": current_mode,
                    },
                )
            )

        det_inc_map[det_id] = inc_id
        updates.append(
            CorrelatedIncidentUpdate(
                incident_id=inc_id,
                detection_id=det_id,
                created_new=created_new,
                status=current_status,
                severity=current_sev,
                analysis_mode=current_mode,
                enqueued_job_id=enqueued_job_id,
            )
        )

    return CorrelationBatchResult(
        detection_incident_map=det_inc_map,
        updates=tuple(updates),
        sse_events=tuple(sse_events),
    )


def transition_incident_status(
    session: Session,
    *,
    incident_id: str,
    target_status: str,
    resolved_at: str | None = None,
) -> tuple[str, str]:
    """Validate and apply an incident lifecycle transition in SQLite."""
    row = session.execute(
        text(
            "SELECT status, rule_severity, COALESCE(final_severity, rule_severity) "
            "FROM incidents WHERE id = :id"
        ),
        {"id": incident_id},
    ).first()
    if row is None:
        raise ValueError(f"Incident '{incident_id}' not found.")
    current_status = str(row[0])
    if current_status == target_status:
        return current_status, str(row[2])

    validate_incident_transition(current_status, target_status)
    effective_resolved = (
        resolved_at or utc_now_iso() if target_status in ("resolved", "closed_benign") else None
    )
    if target_status == "queued" and current_status == "needs_human":
        session.execute(
            text("UPDATE incidents SET status = :st, resolved_at = NULL WHERE id = :id"),
            {"st": target_status, "id": incident_id},
        )
    else:
        session.execute(
            text(
                """
                UPDATE incidents
                SET status = :st,
                    resolved_at = COALESCE(:res_at, resolved_at)
                WHERE id = :id
                """
            ),
            {"st": target_status, "res_at": effective_resolved, "id": incident_id},
        )
    return current_status, str(row[2])

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.sanitize import (
    CMDLINE_TEXT_CAP,
    DEFAULT_TEXT_CAP,
    sanitize_untrusted_text,
)
from backend.app.core.time import format_utc_iso, parse_utc_iso, utc_now_iso

SNAPSHOT_SAFETY_FALLBACK_S = 10


@dataclass(frozen=True, slots=True)
class AffectedFileRecord:
    """Lineage-reconciled file record associated with an incident."""

    file_id: str | None
    rel_path_untrusted: str
    current_rel_path_untrusted: str
    change_type: str
    classification: str  # "directly_affected" | "potentially_affected"
    entropy_before: float | None
    entropy_after: float | None
    sha256_before: str | None
    sha256_after: str | None
    tainted: bool
    telemetry_incomplete: bool
    missing_fields: tuple[str, ...]
    event_ids: tuple[int, ...]
    rule_ids: tuple[str, ...]
    first_ts: str
    last_ts: str


@dataclass(frozen=True, slots=True)
class AffectedFilesResult:
    """Complete affected-file inventory for an incident."""

    incident_id: str
    scope_id: str | None
    items: tuple[AffectedFileRecord, ...]
    directly_affected_count: int
    potentially_affected_count: int
    telemetry_gaps_present: bool


def _load_incident_core(session: Session, incident_id: str) -> dict[str, Any]:
    row = session.execute(
        text(
            """
            SELECT id, endpoint_id, scope_id, title, category, status,
                   rule_severity, final_severity, confidence, analysis_mode,
                   dedupe_key, first_suspicious_at, last_event_at, detected_at,
                   resolved_at, assessment_json, created_at
            FROM incidents
            WHERE id = :id
            """
        ),
        {"id": incident_id},
    ).first()
    if row is None:
        raise ValueError(f"Incident '{incident_id}' not found.")
    return {
        "id": str(row[0]),
        "endpoint_id": str(row[1]),
        "scope_id": str(row[2]) if row[2] else None,
        "title": str(row[3]),
        "category": str(row[4]),
        "status": str(row[5]),
        "rule_severity": str(row[6]),
        "final_severity": str(row[7]) if row[7] else None,
        "confidence": str(row[8]) if row[8] else None,
        "analysis_mode": str(row[9]),
        "dedupe_key": str(row[10]),
        "first_suspicious_at": str(row[11]) if row[11] else str(row[13]),
        "last_event_at": str(row[12]) if row[12] else str(row[13]),
        "detected_at": str(row[13]),
        "resolved_at": str(row[14]) if row[14] else None,
        "assessment": json.loads(str(row[15])) if row[15] else None,
        "created_at": str(row[16]),
    }


def _sanitize_field(
    val: str | None, *, max_len: int = DEFAULT_TEXT_CAP
) -> tuple[str, bool, tuple[str, ...]]:
    res = sanitize_untrusted_text(val, max_len=max_len)
    return res.text, res.tainted, res.markers


def get_endpoint_health_for_incident(
    session: Session,
    incident_id: str,
    *,
    window_min: int = 120,
) -> dict[str, Any]:
    """Compute heartbeat continuity metrics and R7 gaps for the incident endpoint (T06)."""
    inc = _load_incident_core(session, incident_id)
    ep_id = inc["endpoint_id"]
    ep_row = session.execute(
        text(
            "SELECT heartbeat_interval_s, last_heartbeat_at, status FROM endpoints WHERE id = :ep"
        ),
        {"ep": ep_id},
    ).first()
    hb_interval = int(ep_row[0]) if ep_row is not None else 5
    anchor_dt = parse_utc_iso(inc["last_event_at"])
    since_dt = anchor_dt - timedelta(minutes=min(max(1, window_min), 120))
    since_iso = format_utc_iso(since_dt)
    until_iso = format_utc_iso(anchor_dt + timedelta(seconds=10))

    hb_rows = session.execute(
        text(
            """
            SELECT id, seq, ts, payload_json
            FROM telemetry_events
            WHERE endpoint_id = :ep AND type = 'heartbeat'
              AND ts >= :since AND ts <= :until
            ORDER BY ts ASC, seq ASC
            """
        ),
        {"ep": ep_id, "since": since_iso, "until": until_iso},
    ).fetchall()

    restarts = session.execute(
        text(
            """
            SELECT COUNT(*) FROM telemetry_events
            WHERE endpoint_id = :ep AND type = 'collector_status'
              AND ts >= :since AND ts <= :until
            """
        ),
        {"ep": ep_id, "since": since_iso, "until": until_iso},
    ).scalar()

    gap_rows = session.execute(
        text(
            """
            SELECT id, ts, severity, summary
            FROM detections
            WHERE endpoint_id = :ep AND rule_id = 'R7'
              AND ts >= :since AND ts <= :until
            ORDER BY ts ASC
            """
        ),
        {"ep": ep_id, "since": since_iso, "until": until_iso},
    ).fetchall()

    gaps: list[dict[str, Any]] = []
    if len(hb_rows) >= 2:
        prev_dt = parse_utc_iso(str(hb_rows[0][2]))
        for r in hb_rows[1:]:
            cur_dt = parse_utc_iso(str(r[2]))
            dur = (cur_dt - prev_dt).total_seconds()
            if dur > max(1, hb_interval) * 3:
                gaps.append(
                    {
                        "start": str(prev_dt.isoformat()),
                        "end": str(r[2]),
                        "duration_s": round(dur, 2),
                    }
                )
            prev_dt = cur_dt

    received = len(hb_rows)
    if received >= 2:
        span_s = max(
            1.0,
            (
                parse_utc_iso(str(hb_rows[-1][2])) - parse_utc_iso(str(hb_rows[0][2]))
            ).total_seconds(),
        )
        expected = max(received, int(span_s // max(1, hb_interval)) + 1)
    else:
        expected = max(received, 1)

    return {
        "endpoint_id": ep_id,
        "endpoint_status": str(ep_row[2]) if ep_row is not None else "unknown",
        "heartbeat_interval_s": hb_interval,
        "last_heartbeat_at": str(ep_row[1]) if ep_row and ep_row[1] else None,
        "expected": expected,
        "received": received,
        "gaps": gaps,
        "r7_detections": [
            {
                "detection_id": str(r[0]),
                "ts": str(r[1]),
                "severity": str(r[2]),
                "summary": str(r[3]),
            }
            for r in gap_rows
        ],
        "collector_restarts": int(restarts or 0),
        "provenance": {
            "origin_table": "telemetry_events/detections",
            "epistemic_status": "observed",
        },
    }


def get_asset_context_for_incident(session: Session, incident_id: str) -> dict[str, Any]:
    """Retrieve endpoint/scope criticality and recent backup state (T07)."""
    inc = _load_incident_core(session, incident_id)
    ep_id = inc["endpoint_id"]
    scope_id = inc["scope_id"]
    ep_row = session.execute(
        text("SELECT criticality FROM endpoints WHERE id = :ep"), {"ep": ep_id}
    ).first()
    ep_crit = str(ep_row[0]) if ep_row else "medium"
    if not scope_id:
        return {
            "scope_id": None,
            "criticality": ep_crit,
            "protected_files": 0,
            "last_backup_at": None,
            "last_verified_at": None,
            "backup_failures_24h": 0,
        }

    sc_row = session.execute(
        text("SELECT criticality FROM protected_scopes WHERE id = :sid"), {"sid": scope_id}
    ).first()
    file_cnt = session.execute(
        text("SELECT COUNT(*) FROM file_baselines WHERE scope_id = :sid"), {"sid": scope_id}
    ).scalar()
    last_snap = session.execute(
        text(
            """
            SELECT MAX(completed_at), MAX(last_verified_at)
            FROM backup_snapshots
            WHERE scope_id = :sid AND status = 'complete'
            """
        ),
        {"sid": scope_id},
    ).first()
    cutoff_24h = format_utc_iso(parse_utc_iso(utc_now_iso()) - timedelta(hours=24))
    failures_24h = session.execute(
        text(
            """
            SELECT COUNT(*) FROM backup_jobs
            WHERE scope_id = :sid AND status IN ('failed', 'interrupted')
              AND started_at >= :cutoff
            """
        ),
        {"sid": scope_id, "cutoff": cutoff_24h},
    ).scalar()

    return {
        "scope_id": scope_id,
        "criticality": str(sc_row[0]) if sc_row else ep_crit,
        "protected_files": int(file_cnt or 0),
        "last_backup_at": str(last_snap[0]) if last_snap and last_snap[0] else None,
        "last_verified_at": str(last_snap[1]) if last_snap and last_snap[1] else None,
        "backup_failures_24h": int(failures_24h or 0),
        "provenance": {
            "origin_table": "protected_scopes/backup_snapshots/backup_jobs",
            "epistemic_status": "observed",
        },
    }


def identify_affected_files(session: Session, incident_id: str) -> AffectedFilesResult:
    """Identify directly vs potentially affected files using actual detections and lineage (T05)."""
    inc = _load_incident_core(session, incident_id)
    ep_id = inc["endpoint_id"]
    scope_id = inc["scope_id"]
    first_ts = inc["first_suspicious_at"]
    last_ts = inc["last_event_at"]

    # Map detection event IDs to fired rules
    det_rows = session.execute(
        text("SELECT id, rule_id, event_ids_json FROM detections WHERE incident_id = :iid"),
        {"iid": incident_id},
    ).fetchall()
    event_rule_map: dict[int, set[str]] = {}
    detection_event_ids: set[int] = set()
    for _, rule_id, ev_json in det_rows:
        for eid in json.loads(str(ev_json)):
            eid_int = int(eid)
            detection_event_ids.add(eid_int)
            event_rule_map.setdefault(eid_int, set()).add(str(rule_id))

    win_since = format_utc_iso(parse_utc_iso(first_ts) - timedelta(seconds=15))
    win_until = format_utc_iso(parse_utc_iso(last_ts) + timedelta(seconds=15))

    ev_rows = session.execute(
        text(
            """
            SELECT id, ts, type, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :ep
              AND type IN ('file_create', 'file_modify', 'file_delete', 'file_rename')
              AND ((ts >= :since AND ts <= :until) OR id IN (
                SELECT value FROM json_each(:det_ids_json)
              ))
            ORDER BY ts ASC, seq ASC, id ASC
            """
        ),
        {
            "ep": ep_id,
            "since": win_since,
            "until": win_until,
            "det_ids_json": json.dumps(sorted(detection_event_ids)),
        },
    ).fetchall()

    # Load baseline index for lineage lookup
    base_by_rel: dict[str, tuple[str, str, float]] = {}
    if scope_id:
        for r in session.execute(
            text("SELECT id, rel_path, sha256, entropy FROM file_baselines WHERE scope_id = :sid"),
            {"sid": scope_id},
        ).fetchall():
            base_by_rel[str(r[1])] = (str(r[0]), str(r[2]), float(r[3]))

    # Track chained rename/modify lineage cleanly by canonical root path
    alias_to_root: dict[str, str] = {}
    groups: dict[str, dict[str, Any]] = {}

    for ev_id, ts, ev_type, pj, ev_tainted in ev_rows:
        ev_id_i = int(ev_id)
        payload = json.loads(str(pj))
        raw_old = payload.get("old_rel_path_untrusted")
        raw_rel = payload.get("rel_path_untrusted")
        raw_new = payload.get("new_rel_path_untrusted")

        old_path, old_taint, _ = _sanitize_field(str(raw_old) if raw_old else None)
        rel_path, rel_taint, _ = _sanitize_field(str(raw_rel) if raw_rel else None)
        new_path, new_taint, _ = _sanitize_field(str(raw_new) if raw_new else None)

        src_key = old_path or rel_path or new_path
        if not src_key:
            continue

        root_key = alias_to_root.get(src_key, src_key)
        if ev_type == "file_rename" and old_path and new_path:
            root_key = alias_to_root.get(old_path, old_path)
            alias_to_root[new_path] = root_key
            alias_to_root[old_path] = root_key

        entry = groups.get(root_key)
        if entry is None:
            base_info = base_by_rel.get(root_key)
            entry = {
                "file_id": base_info[0] if base_info else None,
                "baseline_rel": root_key,
                "current_rel": root_key,
                "change_types": [],
                "entropy_before": base_info[2] if base_info else payload.get("entropy_before"),
                "entropy_after": None,
                "sha256_before": base_info[1] if base_info else payload.get("sha256_before"),
                "sha256_after": None,
                "tainted": bool(ev_tainted) or old_taint or rel_taint or new_taint,
                "event_ids": [],
                "rule_ids": set(),
                "first_ts": str(ts),
                "last_ts": str(ts),
            }
            groups[root_key] = entry

        entry["event_ids"].append(ev_id_i)
        entry["rule_ids"].update(event_rule_map.get(ev_id_i, set()))
        entry["last_ts"] = str(ts)
        if bool(ev_tainted) or old_taint or rel_taint or new_taint:
            entry["tainted"] = True

        ct_short = ev_type.removeprefix("file_")
        if ct_short not in entry["change_types"]:
            entry["change_types"].append(ct_short)

        if entry["entropy_before"] is None and payload.get("entropy_before") is not None:
            entry["entropy_before"] = float(payload["entropy_before"])
        if payload.get("entropy_after") is not None:
            entry["entropy_after"] = float(payload["entropy_after"])

        if entry["sha256_before"] is None and payload.get("sha256_before"):
            entry["sha256_before"] = str(payload["sha256_before"])
        if payload.get("sha256"):
            entry["sha256_after"] = str(payload["sha256"])

        if new_path:
            entry["current_rel"] = new_path
        elif rel_path and ev_type != "file_rename":
            entry["current_rel"] = rel_path

    # Also consult file_changes linked to events in case an outer window file_baseline exists
    fc_rows = session.execute(
        text(
            """
            SELECT fc.file_id, fb.rel_path, fc.old_sha256, fc.new_sha256,
                   fc.old_entropy, fc.new_entropy, fc.old_rel_path, fc.new_rel_path, fc.event_id
            FROM file_changes fc
            JOIN file_baselines fb ON fb.id = fc.file_id
            WHERE fb.scope_id = :sid AND fc.ts >= :since AND fc.ts <= :until
            ORDER BY fc.ts ASC, fc.id ASC
            """
        ),
        {"sid": scope_id or "", "since": win_since, "until": win_until},
    ).fetchall()
    for row in fc_rows:
        fid, base_rel, old_s, new_s, old_e, new_e, _, new_rel_fc, eid_fc = row
        root_key = alias_to_root.get(str(base_rel), str(base_rel))
        if root_key in groups:
            g = groups[root_key]
            if g["file_id"] is None:
                g["file_id"] = str(fid)
            if g["sha256_before"] is None and old_s:
                g["sha256_before"] = str(old_s)
            if g["sha256_after"] is None and new_s:
                g["sha256_after"] = str(new_s)
            if g["entropy_before"] is None and old_e is not None:
                g["entropy_before"] = float(old_e)
            if g["entropy_after"] is None and new_e is not None:
                g["entropy_after"] = float(new_e)
            if new_rel_fc and str(new_rel_fc) != root_key:
                g["current_rel"] = sanitize_untrusted_text(str(new_rel_fc)).text
            if int(eid_fc) in event_rule_map:
                g["rule_ids"].update(event_rule_map[int(eid_fc)])

    items: list[AffectedFileRecord] = []
    direct_count = 0
    pot_count = 0

    for root_key in sorted(groups.keys()):
        g = groups[root_key]
        cts = g["change_types"]
        if "modify" in cts and "rename" in cts:
            change_type = "modified_and_renamed"
        elif cts:
            past_map = {
                "modify": "modified",
                "rename": "renamed",
                "create": "created",
                "delete": "deleted",
            }
            change_type = past_map.get(cts[-1], cts[-1])
        else:
            change_type = "modified"

        e_before = g["entropy_before"]
        e_after = g["entropy_after"]
        ent_jump = (
            (e_after - e_before) >= 1.5 if (e_before is not None and e_after is not None) else False
        )
        ext_changed = Path(root_key).suffix.lower() != Path(g["current_rel"]).suffix.lower()
        file_rules = {r for r in g["rule_ids"] if r in ("R1", "R2", "R3", "R4")}
        in_detection_events = any(eid in detection_event_ids for eid in g["event_ids"])
        is_canary = Path(root_key).name.startswith(".canary_")
        is_internal_sim_state = Path(root_key).name in (".sim_state.json", ".sandbox_manifest.json")

        # Directly affected (linked to attack rules/tamper/canary) vs potentially affected
        if is_internal_sim_state:
            classification = "potentially_affected"
        elif (
            file_rules
            or (in_detection_events and (change_type != "created" or is_canary))
            or ent_jump
            or ext_changed
            or is_canary
        ):
            classification = "directly_affected"
        else:
            classification = "potentially_affected"

        missing: list[str] = []
        if g["sha256_after"] is None and change_type != "deleted":
            missing.append("sha256_after")
        if e_after is None and change_type != "deleted":
            missing.append("entropy_after")
        if g["file_id"] is None:
            missing.append("baseline_file_id")

        if classification == "directly_affected":
            direct_count += 1
        else:
            pot_count += 1

        items.append(
            AffectedFileRecord(
                file_id=g["file_id"],
                rel_path_untrusted=root_key,
                current_rel_path_untrusted=g["current_rel"],
                change_type=change_type,
                classification=classification,
                entropy_before=round(float(e_before), 4) if e_before is not None else None,
                entropy_after=round(float(e_after), 4) if e_after is not None else None,
                sha256_before=g["sha256_before"],
                sha256_after=g["sha256_after"],
                tainted=bool(g["tainted"]),
                telemetry_incomplete=bool(missing),
                missing_fields=tuple(missing),
                event_ids=tuple(g["event_ids"]),
                rule_ids=tuple(sorted(g["rule_ids"])),
                first_ts=g["first_ts"],
                last_ts=g["last_ts"],
            )
        )

    health = get_endpoint_health_for_incident(session, incident_id, window_min=120)
    gaps_present = bool(health["gaps"] or health["r7_detections"] or health["received"] == 0)

    return AffectedFilesResult(
        incident_id=incident_id,
        scope_id=scope_id,
        items=tuple(items),
        directly_affected_count=direct_count,
        potentially_affected_count=pot_count,
        telemetry_gaps_present=gaps_present,
    )


def get_process_context_for_incident(
    session: Session,
    incident_id: str,
    *,
    limit: int = 30,
) -> list[dict[str, Any]]:
    """Retrieve endpoint process_start events without fabricating file attribution (T04)."""
    inc = _load_incident_core(session, incident_id)
    ep_id = inc["endpoint_id"]
    since_iso = format_utc_iso(parse_utc_iso(inc["first_suspicious_at"]) - timedelta(seconds=60))
    until_iso = format_utc_iso(parse_utc_iso(inc["last_event_at"]) + timedelta(seconds=30))

    rows = session.execute(
        text(
            """
            SELECT id, ts, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :ep AND type = 'process_start'
              AND ts >= :since AND ts <= :until
            ORDER BY ts ASC, seq ASC
            LIMIT :limit
            """
        ),
        {"ep": ep_id, "since": since_iso, "until": until_iso, "limit": limit},
    ).fetchall()

    results: list[dict[str, Any]] = []
    for ev_id, ts, pj, ev_tainted in rows:
        p = json.loads(str(pj))
        name_txt, name_taint, _ = _sanitize_field(p.get("name_untrusted"))
        cmd_txt, cmd_taint, _ = _sanitize_field(
            p.get("cmdline_untrusted"), max_len=CMDLINE_TEXT_CAP
        )
        parent_txt, parent_taint, _ = _sanitize_field(p.get("parent_name_untrusted"))
        results.append(
            {
                "event_id": int(ev_id),
                "ts": str(ts),
                "pid": p.get("pid"),
                "name_untrusted": name_txt,
                "cmdline_untrusted": cmd_txt,
                "parent_name_untrusted": parent_txt,
                "started_at": p.get("started_at") or str(ts),
                "tainted": bool(ev_tainted) or name_taint or cmd_taint or parent_taint,
                "attribution_status": "temporal_correlation_only_no_kernel_pid_attribution",
            }
        )
    return results


def compute_context_signals_for_incident(
    session: Session,
    incident_id: str,
) -> dict[str, Any]:
    """Compute pure deterministic context signals supporting benign vs malicious testing (T08)."""
    inc = _load_incident_core(session, incident_id)
    ep_id = inc["endpoint_id"]
    scope_id = inc["scope_id"]
    first_ts = inc["first_suspicious_at"]
    last_ts = inc["last_event_at"]
    affected = identify_affected_files(session, incident_id)

    backup_running = 0
    if scope_id:
        backup_running = int(
            session.execute(
                text(
                    """
                    SELECT COUNT(*) FROM backup_jobs
                    WHERE scope_id = :sid
                      AND started_at <= :last_ts
                      AND (finished_at IS NULL OR finished_at >= :first_ts)
                    """
                ),
                {"sid": scope_id, "first_ts": first_ts, "last_ts": last_ts},
            ).scalar()
            or 0
        )

    span_s = max(1.0, (parse_utc_iso(last_ts) - parse_utc_iso(first_ts)).total_seconds())
    burst_rate = round(len(affected.items) / span_s, 3)

    canary_touched = any(
        Path(it.rel_path_untrusted).name.startswith(".canary_") for it in affected.items
    )
    ext_changes = sorted(
        {
            (
                f"{Path(it.rel_path_untrusted).suffix or '(none)'}"
                f"->{Path(it.current_rel_path_untrusted).suffix or '(none)'}"
            )
            for it in affected.items
            if Path(it.rel_path_untrusted).suffix != Path(it.current_rel_path_untrusted).suffix
        }
    )

    entropy_jumps = [
        round(it.entropy_after - it.entropy_before, 4)
        for it in affected.items
        if it.entropy_before is not None and it.entropy_after is not None
    ]
    max_entropy_delta = max(entropy_jumps) if entropy_jumps else 0.0
    only_plain_modifies = bool(affected.items) and all(
        it.change_type in ("modified", "created") and not ext_changes and max_entropy_delta < 1.0
        for it in affected.items
    )

    tainted_count = int(
        session.execute(
            text(
                """
                SELECT COUNT(*) FROM telemetry_events
                WHERE endpoint_id = :ep AND tainted = 1
                  AND ts >= :since AND ts <= :until
                """
            ),
            {
                "ep": ep_id,
                "since": format_utc_iso(parse_utc_iso(first_ts) - timedelta(seconds=60)),
                "until": format_utc_iso(parse_utc_iso(last_ts) + timedelta(seconds=60)),
            },
        ).scalar()
        or 0
    )

    procs = get_process_context_for_incident(session, incident_id)
    hint_names = sorted({p["name_untrusted"] for p in procs if p["name_untrusted"]})

    return {
        "backup_running_in_window": backup_running > 0,
        "burst_files_per_s": burst_rate,
        "affected_file_count": len(affected.items),
        "directly_affected_count": affected.directly_affected_count,
        "potentially_affected_count": affected.potentially_affected_count,
        "canary_touched": canary_touched,
        "ext_change_pattern": ext_changes,
        "max_entropy_delta": max_entropy_delta,
        "low_entropy_same_ext_only": only_plain_modifies,
        "user_tool_lineage_hint": hint_names[:10],
        "injection_markers_detected": tainted_count > 0 or any(it.tainted for it in affected.items),
        "tainted_telemetry_count": tainted_count,
        "provenance": {
            "origin_table": "telemetry_events/backup_jobs/file_changes",
            "epistemic_status": "inferred",
            "uncertainty": (
                "User-mode process polling does not provide kernel PID-to-file attribution."
            ),
        },
    }


def list_scope_snapshots_for_incident(
    session: Session,
    incident_id: str,
    *,
    before: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """List complete snapshots for the incident scope with overlap and continuity metadata (T09)."""
    inc = _load_incident_core(session, incident_id)
    if not inc["scope_id"]:
        return []

    first_dt = parse_utc_iso(inc["first_suspicious_at"])
    hb_row = session.execute(
        text("SELECT heartbeat_interval_s FROM endpoints WHERE id = :ep"),
        {"ep": inc["endpoint_id"]},
    ).first()
    hb_int = int(hb_row[0]) if hb_row else 5
    lim = min(max(1, limit), 20)

    if before is not None:
        rows = session.execute(
            text(
                """
                SELECT id, status, started_at, completed_at, file_count,
                       total_bytes, integrity_status, last_verified_at
                FROM backup_snapshots
                WHERE scope_id = :sid AND status = 'complete'
                  AND completed_at IS NOT NULL AND completed_at <= :before
                ORDER BY completed_at DESC, id DESC
                LIMIT :limit
                """
            ),
            {"sid": inc["scope_id"], "before": before, "limit": lim},
        ).fetchall()
    else:
        recent_rows = session.execute(
            text(
                """
                SELECT id, status, started_at, completed_at, file_count,
                       total_bytes, integrity_status, last_verified_at
                FROM backup_snapshots
                WHERE scope_id = :sid AND status = 'complete'
                ORDER BY completed_at DESC, id DESC
                LIMIT :limit
                """
            ),
            {"sid": inc["scope_id"], "limit": lim},
        ).fetchall()
        # Reserve up to half the bounded window for pre-incident snapshots so
        # ongoing scheduled backups never push clean pre-incident points out of reach.
        pre_limit = max(5, lim // 2)
        pre_rows = session.execute(
            text(
                """
                SELECT id, status, started_at, completed_at, file_count,
                       total_bytes, integrity_status, last_verified_at
                FROM backup_snapshots
                WHERE scope_id = :sid AND status = 'complete'
                  AND completed_at IS NOT NULL AND completed_at < :first_ts
                ORDER BY completed_at DESC, id DESC
                LIMIT :pre_limit
                """
            ),
            {
                "sid": inc["scope_id"],
                "first_ts": inc["first_suspicious_at"],
                "pre_limit": pre_limit,
            },
        ).fetchall()
        pre_ids = {str(r[0]) for r in pre_rows}
        recent_keep = [r for r in recent_rows if str(r[0]) not in pre_ids][
            : max(0, lim - len(pre_rows))
        ]
        merged = {str(r[0]): r for r in (*recent_keep, *pre_rows)}
        rows = sorted(
            merged.values(),
            key=lambda r: (str(r[3] or ""), str(r[0])),
            reverse=True,
        )[:lim]

    out: list[dict[str, Any]] = []
    for r in rows:
        sid, status, st_at, comp_at, fcnt, tbytes, istatus, lver = r
        comp_str = str(comp_at)
        st_dt = parse_utc_iso(str(st_at))
        comp_dt = parse_utc_iso(comp_str)
        snap_dur = max(0.0, (comp_dt - st_dt).total_seconds())
        margin_s = max(float(SNAPSHOT_SAFETY_FALLBACK_S), 2.0 * float(hb_int), snap_dur)
        overlaps = not (st_dt < first_dt and comp_dt <= first_dt - timedelta(seconds=margin_s))

        gap_count = session.execute(
            text(
                """
                SELECT COUNT(*) FROM detections
                WHERE endpoint_id = :ep AND rule_id = 'R7'
                  AND ts >= :st AND ts <= :comp
                """
            ),
            {"ep": inc["endpoint_id"], "st": str(st_at), "comp": comp_str},
        ).scalar()

        out.append(
            {
                "snapshot_id": str(sid),
                "status": str(status),
                "started_at": str(st_at),
                "completed_at": comp_str,
                "file_count": int(fcnt or 0),
                "total_bytes": int(tbytes or 0),
                "integrity_status": str(istatus),
                "last_verified_at": str(lver) if lver else None,
                "overlaps_incident_window": overlaps,
                "heartbeat_continuous": int(gap_count or 0) == 0,
            }
        )
    return out


def store_evidence_item(
    session: Session,
    *,
    incident_id: str,
    kind: str,
    source: str,
    content: dict[str, Any],
    tainted: bool = False,
    tool_call_id: str | None = None,
) -> str:
    """Persist an idempotent canonical evidence row with SHA-256 hash and tainted flag."""
    payload_str = canonical_json(content)
    content_sha = sha256_bytes(payload_str.encode("utf-8"))
    existing = session.execute(
        text(
            """
            SELECT id FROM incident_evidence
            WHERE incident_id = :iid AND kind = :kind AND content_sha256 = :sha
            LIMIT 1
            """
        ),
        {"iid": incident_id, "kind": kind, "sha": content_sha},
    ).first()
    if existing is not None:
        return str(existing[0])

    ev_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO incident_evidence (
              id, incident_id, kind, source, tool_call_id,
              content_json, content_sha256, tainted, created_at
            )
            VALUES (
              :id, :iid, :kind, :source, :tcid,
              :cjson, :csha, :tainted, :now
            )
            """
        ),
        {
            "id": ev_id,
            "iid": incident_id,
            "kind": kind,
            "source": source,
            "tcid": tool_call_id,
            "cjson": payload_str,
            "csha": content_sha,
            "tainted": 1 if tainted else 0,
            "now": utc_now_iso(),
        },
    )
    return ev_id


def collect_and_persist_incident_evidence(
    session: Session,
    incident_id: str,
) -> dict[str, Any]:
    """Collect multi-source evidence for an incident and persist provenance-tagged records."""
    inc = _load_incident_core(session, incident_id)
    evidence_ids: list[str] = []

    # 1. File changes & affected files
    affected = identify_affected_files(session, incident_id)
    if affected.items:
        fc_tainted = any(it.tainted for it in affected.items)
        ev_fc = store_evidence_item(
            session,
            incident_id=incident_id,
            kind="file_change",
            source="collector",
            tainted=fc_tainted,
            content={
                "directly_affected_count": affected.directly_affected_count,
                "potentially_affected_count": affected.potentially_affected_count,
                "files": [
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
                        "rule_ids": list(it.rule_ids),
                        "event_ids": list(it.event_ids),
                    }
                    for it in affected.items
                ],
                "provenance": {
                    "origin_table": "telemetry_events/file_changes/detections",
                    "epistemic_status": "observed",
                    "uncertainty": (
                        "Lineage inferred across rename/modify sequence where "
                        "exact inodes are unavailable on user-mode watchdog."
                    ),
                },
            },
        )
        evidence_ids.append(ev_fc)

    # 2. Process context (strictly no fabricated file-modification attribution)
    procs = get_process_context_for_incident(session, incident_id)
    if procs:
        ev_proc = store_evidence_item(
            session,
            incident_id=incident_id,
            kind="process",
            source="collector",
            tainted=any(p["tainted"] for p in procs),
            content={
                "processes": procs,
                "provenance": {
                    "origin_table": "telemetry_events",
                    "origin_ids": [p["event_id"] for p in procs],
                    "epistemic_status": "observed",
                    "uncertainty": (
                        "Processes were observed concurrently in the incident time window; "
                        "user-mode psutil polling does not attribute file writes to a PID."
                    ),
                },
            },
        )
        evidence_ids.append(ev_proc)

    # 3. Endpoint heartbeat health
    health = get_endpoint_health_for_incident(session, incident_id)
    ev_hb = store_evidence_item(
        session,
        incident_id=incident_id,
        kind="heartbeat_gap",
        source="detector",
        tainted=False,
        content=health,
    )
    evidence_ids.append(ev_hb)

    # 4. Backup snapshots & latest verifications
    snapshots = list_scope_snapshots_for_incident(session, incident_id)
    asset_ctx = get_asset_context_for_incident(session, incident_id)
    ver_rows = []
    if inc["scope_id"]:
        ver_rows = [
            {
                "verification_id": str(r[0]),
                "snapshot_id": str(r[1]),
                "depth": str(r[2]),
                "result": str(r[3]),
                "finished_at": str(r[4]),
            }
            for r in session.execute(
                text(
                    """
                    SELECT sv.id, sv.snapshot_id, sv.depth, sv.result, sv.finished_at
                    FROM snapshot_verifications sv
                    JOIN backup_snapshots bs ON bs.id = sv.snapshot_id
                    WHERE bs.scope_id = :sid
                    ORDER BY sv.finished_at DESC
                    LIMIT 20
                    """
                ),
                {"sid": inc["scope_id"]},
            ).fetchall()
        ]

    ev_bkp = store_evidence_item(
        session,
        incident_id=incident_id,
        kind="backup_state",
        source="detector",
        tainted=False,
        content={
            "asset_context": asset_ctx,
            "snapshots": snapshots,
            "recent_verifications": ver_rows,
            "provenance": {
                "origin_table": "backup_snapshots/snapshot_verifications",
                "epistemic_status": "observed",
                "uncertainty": (
                    "Snapshot availability alone does not guarantee pre-attack cleanliness "
                    "until per-file 7-signal scoring completes."
                ),
            },
        },
    )
    evidence_ids.append(ev_bkp)

    if ver_rows:
        ev_ver = store_evidence_item(
            session,
            incident_id=incident_id,
            kind="verification",
            source="detector",
            tainted=False,
            content={
                "verifications": ver_rows,
                "provenance": {
                    "origin_table": "snapshot_verifications",
                    "origin_ids": [v["verification_id"] for v in ver_rows],
                    "epistemic_status": "observed",
                },
            },
        )
        evidence_ids.append(ev_ver)

    # 5. Context signals
    ctx = compute_context_signals_for_incident(session, incident_id)
    ev_ctx = store_evidence_item(
        session,
        incident_id=incident_id,
        kind="context_signals",
        source="detector",
        tainted=bool(ctx.get("injection_markers_detected")),
        content=ctx,
    )
    evidence_ids.append(ev_ctx)

    return {
        "incident": inc,
        "affected": affected,
        "processes": procs,
        "health": health,
        "asset_context": asset_ctx,
        "snapshots": snapshots,
        "verifications": ver_rows,
        "context_signals": ctx,
        "evidence_ids": evidence_ids,
    }

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso, parse_utc_iso
from backend.app.detect.rules.base import (
    DetectionCandidate,
    RuleConfig,
    StoredEventView,
    load_enabled_rules,
)
from backend.app.detect.rules.r1_mass_modify import evaluate_r1
from backend.app.detect.rules.r2_mass_rename import evaluate_r2
from backend.app.detect.rules.r3_entropy_spike import evaluate_r3
from backend.app.detect.rules.r4_canary import evaluate_r4
from backend.app.detect.rules.r5_recovery_inhibition import evaluate_r5
from backend.app.detect.rules.r6_backup_health import evaluate_r6
from backend.app.detect.rules.r7_heartbeat_gap import (
    check_heartbeat_timeout,
    evaluate_r7_from_events,
)
from backend.app.detect.rules.r8_script_host import evaluate_r8
from backend.app.detect.severity import apply_severity_floor
from backend.app.incidents.manager import correlate_detections_in_tx


@dataclass(frozen=True, slots=True)
class PersistedDetection:
    """Persisted detection row metadata for SSE publication and tests."""

    id: str
    rule_id: str
    endpoint_id: str
    ts: str
    severity: str
    summary: str
    event_ids: tuple[int, ...]
    dedupe_key: str
    incident_id: str | None = None
    sse_events: tuple[tuple[str, dict[str, Any]], ...] = ()


def _load_window_events(
    session: Session,
    *,
    endpoint_id: str,
    since_ts: str,
    until_ts: str,
) -> list[StoredEventView]:
    rows = session.execute(
        text(
            """
            SELECT id, endpoint_id, seq, ts, type, payload_json, tainted
            FROM telemetry_events
            WHERE endpoint_id = :endpoint_id AND ts >= :since_ts AND ts <= :until_ts
            ORDER BY ts ASC, seq ASC
            """
        ),
        {"endpoint_id": endpoint_id, "since_ts": since_ts, "until_ts": until_ts},
    ).fetchall()
    return [
        StoredEventView(
            id=int(r[0]),
            endpoint_id=str(r[1]),
            seq=int(r[2]),
            ts=str(r[3]),
            type=str(r[4]),
            payload=json.loads(r[5]),
            tainted=bool(r[6]),
        )
        for r in rows
    ]


def _load_baseline_maps(
    session: Session, *, endpoint_id: str
) -> tuple[dict[str, float], dict[str, str]]:
    rows = session.execute(
        text(
            """
            SELECT fb.rel_path, fb.entropy, fb.sha256
            FROM file_baselines fb
            JOIN protected_scopes ps ON ps.id = fb.scope_id
            WHERE ps.endpoint_id = :endpoint_id
            """
        ),
        {"endpoint_id": endpoint_id},
    ).fetchall()
    entropies = {str(r[0]): float(r[1]) for r in rows}
    hashes = {str(r[0]): str(r[2]) for r in rows}
    return entropies, hashes


def _persist_candidates(
    session: Session,
    candidates: list[DetectionCandidate],
    rules: dict[str, RuleConfig],
) -> list[PersistedDetection]:
    raw_persisted: list[dict[str, Any]] = []
    for cand in candidates:
        existing = session.execute(
            text("SELECT id FROM detections WHERE dedupe_key = :dedupe_key LIMIT 1"),
            {"dedupe_key": cand.dedupe_key},
        ).first()
        if existing is not None:
            continue

        rule = rules.get(cand.rule_id)
        floor = getattr(rule, "severity_floor", cand.severity)
        severity = apply_severity_floor(cand.severity, floor)
        det_id = new_ulid()
        session.execute(
            text(
                """
                INSERT INTO detections (
                  id, rule_id, endpoint_id, incident_id, ts, severity,
                  summary, event_ids_json, dedupe_key
                )
                VALUES (
                  :id, :rule_id, :endpoint_id, NULL, :ts, :severity,
                  :summary, :event_ids_json, :dedupe_key
                )
                """
            ),
            {
                "id": det_id,
                "rule_id": cand.rule_id,
                "endpoint_id": cand.endpoint_id,
                "ts": cand.ts,
                "severity": severity,
                "summary": cand.summary,
                "event_ids_json": json.dumps(list(cand.event_ids)),
                "dedupe_key": cand.dedupe_key,
            },
        )
        raw_persisted.append(
            {
                "id": det_id,
                "rule_id": cand.rule_id,
                "endpoint_id": cand.endpoint_id,
                "ts": cand.ts,
                "severity": severity,
                "summary": cand.summary,
                "event_ids": cand.event_ids,
                "dedupe_key": cand.dedupe_key,
            }
        )

    if not raw_persisted:
        return []

    corr = correlate_detections_in_tx(session, detections=raw_persisted, rules=rules)
    persisted: list[PersistedDetection] = []
    for idx, item in enumerate(raw_persisted):
        det_id = str(item["id"])
        persisted.append(
            PersistedDetection(
                id=det_id,
                rule_id=str(item["rule_id"]),
                endpoint_id=str(item["endpoint_id"]),
                ts=str(item["ts"]),
                severity=str(item["severity"]),
                summary=str(item["summary"]),
                event_ids=tuple(item["event_ids"]),
                dedupe_key=str(item["dedupe_key"]),
                incident_id=corr.detection_incident_map.get(det_id),
                sse_events=corr.sse_events if idx == len(raw_persisted) - 1 else (),
            )
        )
    return persisted


def evaluate_events(
    session: Session,
    *,
    endpoint_id: str,
    sandbox_root: str,
    new_events: list[StoredEventView],
) -> list[PersistedDetection]:
    """Run deterministic rules R1-R8 on newly accepted telemetry events within caller tx."""
    if not new_events:
        return []

    rules = load_enabled_rules(session)
    if not rules:
        return []

    timestamps = [parse_utc_iso(ev.ts) for ev in new_events]
    min_dt = min(timestamps) - timedelta(seconds=60)
    max_dt = max(timestamps)
    window_events = _load_window_events(
        session,
        endpoint_id=endpoint_id,
        since_ts=format_utc_iso(min_dt),
        until_ts=format_utc_iso(max_dt),
    )
    baseline_entropies, baseline_hashes = _load_baseline_maps(session, endpoint_id=endpoint_id)

    candidates: list[DetectionCandidate] = []
    if "R1" in rules:
        candidates.extend(evaluate_r1(rules["R1"], new_events, window_events, baseline_hashes))
    if "R2" in rules:
        candidates.extend(evaluate_r2(rules["R2"], new_events, window_events))
    if "R3" in rules:
        candidates.extend(evaluate_r3(rules["R3"], new_events, window_events, baseline_entropies))
    if "R4" in rules:
        candidates.extend(evaluate_r4(rules["R4"], new_events))
    if "R5" in rules:
        candidates.extend(evaluate_r5(rules["R5"], new_events))
    if "R6" in rules:
        candidates.extend(evaluate_r6(rules["R6"], new_events))
    if "R7" in rules:
        candidates.extend(evaluate_r7_from_events(rules["R7"], new_events))
    if "R8" in rules:
        candidates.extend(evaluate_r8(rules["R8"], new_events, sandbox_root=sandbox_root))

    return _persist_candidates(session, candidates, rules)


def check_all_heartbeat_gaps(
    session: Session,
    *,
    now: datetime | None = None,
) -> list[PersistedDetection]:
    """Check online endpoints for missed heartbeats and emit R7 detections when stale."""
    rules = load_enabled_rules(session)
    r7 = rules.get("R7")
    if r7 is None:
        return []

    check_dt = now or datetime.now(UTC)
    rows = session.execute(
        text(
            """
            SELECT id, last_heartbeat_at, heartbeat_interval_s
            FROM endpoints
            WHERE status = 'online' AND last_heartbeat_at IS NOT NULL
            """
        )
    ).fetchall()

    candidates: list[DetectionCandidate] = []
    for ep_id, last_hb, interval_s in rows:
        cand = check_heartbeat_timeout(
            rule=r7,
            endpoint_id=str(ep_id),
            last_heartbeat_at=str(last_hb),
            heartbeat_interval_s=int(interval_s),
            now=check_dt,
        )
        if cand is not None:
            session.execute(
                text("UPDATE endpoints SET status = 'offline' WHERE id = :id"),
                {"id": ep_id},
            )
            candidates.append(cand)

    return _persist_candidates(session, candidates, rules)

from __future__ import annotations

from datetime import datetime

from backend.app.core.time import format_utc_iso, parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r7_from_events(
    rule: RuleConfig,
    new_events: list[StoredEventView],
) -> list[DetectionCandidate]:
    """R7: Detect explicit heartbeat sequence gap markers or collector_status stopped."""
    for ev in new_events:
        if ev.type == "collector_status" and str(ev.payload.get("status") or "").lower() in (
            "stopped",
            "crashed",
            "gap",
        ):
            bucket = int(parse_utc_iso(ev.ts).timestamp() // 30)
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=ev.endpoint_id,
                    ts=ev.ts,
                    severity=rule.severity_floor,
                    summary="Collector reported unexpected shutdown or telemetry gap",
                    event_ids=(ev.id,),
                    dedupe_key=f"{rule.id}:{ev.endpoint_id}:{bucket}",
                )
            ]
    return []


def check_heartbeat_timeout(
    *,
    rule: RuleConfig,
    endpoint_id: str,
    last_heartbeat_at: str,
    heartbeat_interval_s: int,
    now: datetime,
) -> DetectionCandidate | None:
    """R7: Fire when an online endpoint exceeds missed_intervals * heartbeat_interval_s."""
    missed_intervals = int(rule.params.get("missed_intervals", 3))
    max_age_s = missed_intervals * max(1, heartbeat_interval_s)
    last_dt = parse_utc_iso(last_heartbeat_at)
    age_s = (now - last_dt).total_seconds()
    if age_s > max_age_s:
        bucket = int(now.timestamp() // max(15, int(max_age_s)))
        return DetectionCandidate(
            rule_id=rule.id,
            endpoint_id=endpoint_id,
            ts=format_utc_iso(now),
            severity=rule.severity_floor,
            summary=(
                f"Collector heartbeat gap detected: {age_s:.1f}s elapsed (threshold {max_age_s}s)"
            ),
            event_ids=(),
            dedupe_key=f"{rule.id}:{endpoint_id}:{bucket}",
        )
    return None

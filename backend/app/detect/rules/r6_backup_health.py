from __future__ import annotations

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r6(
    rule: RuleConfig,
    new_events: list[StoredEventView],
) -> list[DetectionCandidate]:
    """R6: Backup failure, interruption, or missed schedule event."""
    for ev in new_events:
        if ev.type != "backup_event":
            continue
        status = str(ev.payload.get("status") or "").lower()
        if status in ("failed", "interrupted", "missed_schedule"):
            bucket = int(parse_utc_iso(ev.ts).timestamp() // 30)
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=ev.endpoint_id,
                    ts=ev.ts,
                    severity=rule.severity_floor,
                    summary=f"Backup health issue detected: {status}",
                    event_ids=(ev.id,),
                    dedupe_key=f"{rule.id}:{ev.endpoint_id}:{bucket}",
                )
            ]
    return []

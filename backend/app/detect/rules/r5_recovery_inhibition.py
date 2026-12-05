from __future__ import annotations

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r5(
    rule: RuleConfig,
    new_events: list[StoredEventView],
) -> list[DetectionCandidate]:
    """R5: Recovery-inhibition command pattern matched (never executed)."""
    patterns = [str(p).lower() for p in rule.params.get("patterns", [])]
    if not patterns:
        return []

    for ev in new_events:
        if ev.type not in ("process_start", "lab_marker"):
            continue
        cmdline = str(ev.payload.get("cmdline_untrusted") or "").lower()
        marker_cmd = str(ev.payload.get("marker_command_untrusted") or "").lower()
        text_to_check = f"{cmdline} {marker_cmd}".strip()
        matched = next((pat for pat in patterns if pat in text_to_check), None)
        if matched:
            bucket = int(parse_utc_iso(ev.ts).timestamp() // 10)
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=ev.endpoint_id,
                    ts=ev.ts,
                    severity=rule.severity_floor,
                    summary=(
                        f"Recovery inhibition pattern matched ({rule.mitre_technique or 'T1490'})"
                    ),
                    event_ids=(ev.id,),
                    dedupe_key=f"{rule.id}:{ev.endpoint_id}:{bucket}",
                )
            ]
    return []

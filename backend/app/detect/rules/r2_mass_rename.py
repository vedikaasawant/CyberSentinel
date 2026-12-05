from __future__ import annotations

from datetime import timedelta

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r2(
    rule: RuleConfig,
    new_events: list[StoredEventView],
    window_events: list[StoredEventView],
) -> list[DetectionCandidate]:
    """R2: Mass file rename or extension change (default >= 5 within 10 s)."""
    threshold = int(rule.params.get("count", 5))
    window_s = float(rule.params.get("window_s", 10))
    ren_events = [ev for ev in window_events if ev.type == "file_rename"]
    trigger_events = [ev for ev in new_events if ev.type == "file_rename"]
    if not trigger_events:
        return []

    for anchor in trigger_events:
        anchor_dt = parse_utc_iso(anchor.ts)
        cutoff = anchor_dt - timedelta(seconds=window_s)
        in_win = [ev for ev in ren_events if cutoff <= parse_utc_iso(ev.ts) <= anchor_dt]
        distinct_targets: set[str] = set()
        ev_ids: list[int] = []
        for ev in in_win:
            key = str(
                ev.payload.get("new_rel_path_untrusted")
                or ev.payload.get("rel_path_untrusted")
                or ""
            )
            if key:
                distinct_targets.add(key)
                ev_ids.append(ev.id)
        if len(distinct_targets) >= threshold:
            bucket = int(anchor_dt.timestamp() // max(1, int(window_s)))
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=anchor.endpoint_id,
                    ts=anchor.ts,
                    severity=rule.severity_floor,
                    summary=(
                        f"Mass file rename detected: "
                        f"{len(distinct_targets)} files in {int(window_s)}s"
                    ),
                    event_ids=tuple(ev_ids),
                    dedupe_key=f"{rule.id}:{anchor.endpoint_id}:{bucket}",
                )
            ]
    return []

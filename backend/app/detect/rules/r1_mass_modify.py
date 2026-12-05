from __future__ import annotations

from datetime import timedelta

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def _is_content_modification(
    ev: StoredEventView,
    baseline_hashes: dict[str, str],
) -> str | None:
    if ev.type == "file_modify":
        return str(ev.payload.get("rel_path_untrusted") or "") or None
    if ev.type == "file_rename":
        old_rel = str(
            ev.payload.get("old_rel_path_untrusted")
            or ev.payload.get("new_rel_path_untrusted")
            or ""
        )
        sha_before = ev.payload.get("sha256_before") or baseline_hashes.get(old_rel)
        sha_after = ev.payload.get("sha256")
        if sha_before and sha_after and sha_before != sha_after and old_rel:
            return old_rel
    return None


def evaluate_r1(
    rule: RuleConfig,
    new_events: list[StoredEventView],
    window_events: list[StoredEventView],
    baseline_sha_map: dict[str, str] | None = None,
) -> list[DetectionCandidate]:
    """R1: Mass file modification (default >= 8 distinct files modified within 10 s)."""
    threshold = int(rule.params.get("count", 8))
    window_s = float(rule.params.get("window_s", 10))
    hashes = baseline_sha_map or {}
    mod_events = [ev for ev in window_events if _is_content_modification(ev, hashes) is not None]
    trigger_events = [ev for ev in new_events if _is_content_modification(ev, hashes) is not None]
    if not trigger_events:
        return []

    detections: list[DetectionCandidate] = []
    for anchor in trigger_events:
        anchor_dt = parse_utc_iso(anchor.ts)
        cutoff = anchor_dt - timedelta(seconds=window_s)
        in_win = [ev for ev in mod_events if cutoff <= parse_utc_iso(ev.ts) <= anchor_dt]
        distinct_paths: set[str] = set()
        ev_ids: list[int] = []
        for ev in in_win:
            rel = _is_content_modification(ev, hashes)
            if rel:
                distinct_paths.add(rel)
                ev_ids.append(ev.id)
        if len(distinct_paths) >= threshold:
            bucket = int(anchor_dt.timestamp() // max(1, int(window_s)))
            detections.append(
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=anchor.endpoint_id,
                    ts=anchor.ts,
                    severity=rule.severity_floor,
                    summary=(
                        f"Mass file modification detected: "
                        f"{len(distinct_paths)} files in {int(window_s)}s"
                    ),
                    event_ids=tuple(ev_ids),
                    dedupe_key=f"{rule.id}:{anchor.endpoint_id}:{bucket}",
                )
            )
            break
    return detections

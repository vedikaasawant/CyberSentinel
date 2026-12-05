from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView

EXEMPT_COMPRESSED_TYPES = frozenset({"docx", "xlsx", "pdf", "zip", "gz", "png", "jpg", "7z"})


def _is_exempt_type(payload: dict[str, object]) -> bool:
    ftype = str(payload.get("ftype") or "").lower().lstrip(".")
    if ftype in EXEMPT_COMPRESSED_TYPES:
        return True
    for key in ("old_rel_path_untrusted", "rel_path_untrusted", "new_rel_path_untrusted"):
        raw = str(payload.get(key) or "")
        if not raw:
            continue
        p = Path(raw)
        suffixes = [s.lower().lstrip(".") for s in p.suffixes]
        if any(s in EXEMPT_COMPRESSED_TYPES for s in suffixes):
            return True
    return False


def evaluate_r3(
    rule: RuleConfig,
    new_events: list[StoredEventView],
    window_events: list[StoredEventView],
    baseline_entropy_map: dict[str, float] | None = None,
) -> list[DetectionCandidate]:
    """R3: Entropy spike (>= 3 uncompressed files rising > 2.0 bits/byte to > 7.2 in 10 s)."""
    threshold = int(rule.params.get("count", 3))
    delta_min = float(rule.params.get("delta_min", 2.0))
    entropy_floor = float(rule.params.get("entropy_floor", 7.2))
    window_s = float(rule.params.get("window_s", 10))
    baselines = baseline_entropy_map or {}

    relevant = [ev for ev in window_events if ev.type in ("file_modify", "file_rename")]
    triggers = [ev for ev in new_events if ev.type in ("file_modify", "file_rename")]
    if not triggers:
        return []

    for anchor in triggers:
        anchor_dt = parse_utc_iso(anchor.ts)
        cutoff = anchor_dt - timedelta(seconds=window_s)
        spiked_files: set[str] = set()
        ev_ids: list[int] = []
        for ev in relevant:
            if not (cutoff <= parse_utc_iso(ev.ts) <= anchor_dt):
                continue
            if _is_exempt_type(ev.payload):
                continue
            ent_after = ev.payload.get("entropy_after")
            if ent_after is None:
                continue
            ent_after_f = float(ent_after)
            if ent_after_f <= entropy_floor:
                continue
            rel = str(
                ev.payload.get("old_rel_path_untrusted")
                or ev.payload.get("rel_path_untrusted")
                or ev.payload.get("new_rel_path_untrusted")
                or ""
            )
            ent_before_raw = ev.payload.get("entropy_before")
            if ent_before_raw is None and rel in baselines:
                ent_before_raw = baselines[rel]
            if ent_before_raw is None:
                continue
            delta = ent_after_f - float(ent_before_raw)
            if delta > delta_min and rel:
                spiked_files.add(rel)
                ev_ids.append(ev.id)

        if len(spiked_files) >= threshold:
            bucket = int(anchor_dt.timestamp() // max(1, int(window_s)))
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=anchor.endpoint_id,
                    ts=anchor.ts,
                    severity=rule.severity_floor,
                    summary=(
                        f"Entropy spike across {len(spiked_files)} non-compressed files "
                        f"(>{entropy_floor} bits/byte, +{delta_min})"
                    ),
                    event_ids=tuple(ev_ids),
                    dedupe_key=f"{rule.id}:{anchor.endpoint_id}:{bucket}",
                )
            ]
    return []

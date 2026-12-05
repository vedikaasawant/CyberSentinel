from __future__ import annotations

from pathlib import PurePosixPath

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r4(
    rule: RuleConfig,
    new_events: list[StoredEventView],
) -> list[DetectionCandidate]:
    """R4: Canary file touched (modify, rename, or delete)."""
    prefix = str(rule.params.get("canary_prefix", ".canary_"))
    detections: list[DetectionCandidate] = []
    for ev in new_events:
        if ev.type not in ("file_modify", "file_rename", "file_delete"):
            continue
        paths = [
            str(ev.payload.get("rel_path_untrusted") or ""),
            str(ev.payload.get("old_rel_path_untrusted") or ""),
            str(ev.payload.get("new_rel_path_untrusted") or ""),
        ]
        matched_rel = next(
            (p for p in paths if p and PurePosixPath(p.replace("\\", "/")).name.startswith(prefix)),
            None,
        )
        if matched_rel:
            bucket = int(parse_utc_iso(ev.ts).timestamp() // 10)
            detections.append(
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=ev.endpoint_id,
                    ts=ev.ts,
                    severity=rule.severity_floor,
                    summary=f"Canary file touched ({ev.type})",
                    event_ids=(ev.id,),
                    dedupe_key=f"{rule.id}:{ev.endpoint_id}:{bucket}",
                )
            )
            break
    return detections

from __future__ import annotations

from pathlib import PureWindowsPath

from backend.app.core.time import parse_utc_iso
from backend.app.detect.rules.base import DetectionCandidate, RuleConfig, StoredEventView


def evaluate_r8(
    rule: RuleConfig,
    new_events: list[StoredEventView],
    sandbox_root: str = "",
) -> list[DetectionCandidate]:
    """R8: Script host launched from/targeting sandbox with encoded arguments."""
    hosts = {str(h).lower() for h in rule.params.get("hosts", [])}
    encoded_flags = [str(f).lower() for f in rule.params.get("encoded_flags", [])]
    norm_sandbox = sandbox_root.replace("\\", "/").lower().rstrip("/")

    for ev in new_events:
        if ev.type != "process_start":
            continue
        proc_name = PureWindowsPath(str(ev.payload.get("name_untrusted") or "")).name.lower()
        if proc_name not in hosts:
            continue
        cmdline = str(ev.payload.get("cmdline_untrusted") or "").lower()
        cwd = str(ev.payload.get("cwd_untrusted") or "").replace("\\", "/").lower()
        in_sandbox = bool(norm_sandbox) and (
            norm_sandbox in cwd or norm_sandbox in cmdline.replace("\\", "/")
        )
        has_encoded = any(flag in cmdline for flag in encoded_flags)
        if in_sandbox and has_encoded:
            bucket = int(parse_utc_iso(ev.ts).timestamp() // 10)
            return [
                DetectionCandidate(
                    rule_id=rule.id,
                    endpoint_id=ev.endpoint_id,
                    ts=ev.ts,
                    severity=rule.severity_floor,
                    summary=f"Encoded script host activity in sandbox ({proc_name})",
                    event_ids=(ev.id,),
                    dedupe_key=f"{rule.id}:{ev.endpoint_id}:{bucket}",
                )
            ]
    return []

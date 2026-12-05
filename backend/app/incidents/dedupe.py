from __future__ import annotations

from backend.app.core.time import parse_utc_iso

ATTACK_FAMILIES = frozenset({"file_activity", "canary", "recovery_inhibition", "process"})

_RULE_CATEGORY_MAP: dict[str, str] = {
    "R1": "ransomware_like",
    "R2": "ransomware_like",
    "R3": "ransomware_like",
    "R4": "ransomware_like",
    "R5": "recovery_inhibition",
    "R6": "backup_fault",
    "R7": "telemetry_gap",
    "R8": "ransomware_like",
}


def correlation_group_for_family(family: str) -> str:
    """Map a detection rule family to its incident correlation group."""
    if family in ATTACK_FAMILIES:
        return "endpoint_activity"
    if family == "telemetry_gap":
        return "telemetry_gap"
    if family == "backup_health":
        return "backup_fault"
    if family == "injection_marker":
        return "injection_marker"
    return family


def category_for_rule(rule_id: str, family: str) -> str:
    """Return canonical incident category for a detection rule and family."""
    if rule_id in _RULE_CATEGORY_MAP:
        return _RULE_CATEGORY_MAP[rule_id]
    if family == "recovery_inhibition":
        return "recovery_inhibition"
    if family == "telemetry_gap":
        return "telemetry_gap"
    if family == "backup_health":
        return "backup_fault"
    if family in ATTACK_FAMILIES:
        return "ransomware_like"
    return "undetermined"


def compatible_categories_for_group(correlation_group: str) -> tuple[str, ...]:
    """Return persisted incident categories eligible for open-incident correlation."""
    if correlation_group == "endpoint_activity":
        return ("ransomware_like", "recovery_inhibition", "benign_bulk_change", "undetermined")
    if correlation_group == "telemetry_gap":
        return ("telemetry_gap",)
    if correlation_group == "backup_fault":
        return ("backup_fault",)
    return ("undetermined",)


def bucket_5m(ts_iso: str) -> int:
    """Compute the 5-minute epoch bucket index for a UTC ISO timestamp."""
    return int(parse_utc_iso(ts_iso).timestamp() // 300)


def build_incident_dedupe_key(
    *,
    endpoint_id: str,
    scope_id: str | None,
    correlation_group: str,
    ts_iso: str,
) -> str:
    """Build deterministic dedupe key: endpoint + scope + rule-family group + 5m bucket."""
    scope_part = scope_id or "global"
    return f"{endpoint_id}:{scope_part}:{correlation_group}:{bucket_5m(ts_iso)}"

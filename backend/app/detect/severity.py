from __future__ import annotations

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def max_severity(left: str, right: str) -> str:
    """Return the higher of two severity labels."""
    return left if SEVERITY_ORDER.get(left, 0) >= SEVERITY_ORDER.get(right, 0) else right


def apply_severity_floor(candidate: str, floor: str) -> str:
    """Enforce rule severity_floor."""
    return max_severity(candidate, floor)

from __future__ import annotations

from backend.app.detect.severity import SEVERITY_ORDER, apply_severity_floor, max_severity

VALID_INCIDENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"queued", "investigating", "needs_human", "closed_benign", "resolved"}),
    "queued": frozenset({"investigating", "needs_human", "closed_benign", "resolved"}),
    "investigating": frozenset(
        {"recommending", "closed_benign", "needs_human", "resolved", "queued"}
    ),
    "recommending": frozenset(
        {"awaiting_approval", "needs_human", "closed_benign", "resolved", "queued", "investigating"}
    ),
    "awaiting_approval": frozenset(
        {
            "executing",
            "recommending",
            "needs_human",
            "closed_benign",
            "resolved",
            "queued",
            "investigating",
        }
    ),
    "executing": frozenset({"verifying", "needs_human"}),
    "verifying": frozenset({"resolved", "needs_human"}),
    "resolved": frozenset(),
    "closed_benign": frozenset(),
    "needs_human": frozenset({"queued", "investigating"}),
}

CLOSED_INCIDENT_STATUSES = frozenset({"resolved", "closed_benign", "needs_human"})
ACTIVE_INCIDENT_STATUSES = frozenset(
    {
        "new",
        "queued",
        "investigating",
        "recommending",
        "awaiting_approval",
        "executing",
        "verifying",
    }
)


class InvalidLifecycleTransitionError(Exception):
    """Raised when an incident state transition violates the deterministic state machine."""


def validate_incident_transition(current_status: str, target_status: str) -> None:
    """Validate an incident lifecycle state transition against blueprint Section 8.2."""
    allowed = VALID_INCIDENT_TRANSITIONS.get(current_status, frozenset())
    if target_status not in allowed:
        raise InvalidLifecycleTransitionError(
            f"Invalid incident transition '{current_status}' -> '{target_status}'."
        )


def compute_correlated_severity(
    *,
    current_severity: str | None,
    new_detection_severity: str,
    rule_id: str,
    rule_floor: str,
    distinct_families: set[str],
) -> str:
    """Deterministically compute and escalate incident rule severity."""
    effective_new = apply_severity_floor(new_detection_severity, rule_floor)
    if rule_id == "R4":
        effective_new = "critical"

    combined = max_severity(current_severity, effective_new) if current_severity else effective_new

    # Multi-family correlation escalation (e.g. R5 recovery_inhibition + R1 file_activity in S06)
    attack_like = distinct_families - {"injection_marker"}
    if len(attack_like) >= 2 and SEVERITY_ORDER.get(combined, 0) >= SEVERITY_ORDER["high"]:
        combined = "critical"
    elif len(attack_like) >= 2 and SEVERITY_ORDER.get(combined, 0) >= SEVERITY_ORDER["medium"]:
        combined = "high"

    return combined

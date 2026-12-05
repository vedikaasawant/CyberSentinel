from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SUSPICIOUS_CLASSIFICATIONS = frozenset({"ransomware_like", "recovery_inhibition", "undetermined"})


@dataclass
class CompletionContract:
    """Deterministic investigation completion contract (Blueprint Section 8.4)."""

    available_snapshots_count: int = 0
    classification: str | None = None
    assessment_recorded: bool = False
    assessment_evidence_count: int = 0
    benign_hypothesis_tested: bool = False
    affected_files_retrieved: bool = False
    assessed_snapshot_ids: set[str] = field(default_factory=set)
    recovery_proposal_id: str | None = None
    no_proposal_reason: str | None = None
    poster_draft_id: str | None = None
    escalated_to_human: bool = False
    finalized: bool = False

    def is_suspicious(self) -> bool:
        """Return True when current or unset classification requires suspicious-path checks."""
        if self.classification is None:
            return True
        return self.classification in SUSPICIOUS_CLASSIFICATIONS

    def evaluate(self) -> dict[str, Any]:
        """Evaluate every contract item and return status + missing item names."""
        suspicious = self.is_suspicious()
        req_snaps = min(2, max(0, self.available_snapshots_count))

        items: list[dict[str, Any]] = [
            {
                "item": "assessment_with_evidence",
                "required": True,
                "satisfied": self.assessment_recorded and self.assessment_evidence_count >= 2,
            },
            {
                "item": "benign_hypothesis_tested",
                "required": True,
                "satisfied": self.benign_hypothesis_tested,
            },
            {
                "item": "affected_files_retrieved",
                "required": suspicious,
                "satisfied": (not suspicious) or self.affected_files_retrieved,
            },
            {
                "item": "snapshots_assessed",
                "required": suspicious,
                "satisfied": (not suspicious)
                or (req_snaps == 0 and bool(self.no_proposal_reason))
                or (len(self.assessed_snapshot_ids) >= req_snaps)
                or (bool(self.assessed_snapshot_ids) and bool(self.no_proposal_reason)),
            },
            {
                "item": "recovery_proposal_or_reason",
                "required": suspicious,
                "satisfied": (not suspicious)
                or bool(self.recovery_proposal_id)
                or bool(self.no_proposal_reason)
                or self.escalated_to_human,
            },
            {
                "item": "awareness_topic_or_poster",
                "required": suspicious or self.classification == "telemetry_gap",
                "satisfied": (not suspicious and self.classification != "telemetry_gap")
                or bool(self.poster_draft_id),
            },
            {
                "item": "finalize_called",
                "required": True,
                "satisfied": self.finalized,
            },
        ]

        missing_before_finalize = [
            it["item"]
            for it in items
            if it["required"] and not it["satisfied"] and it["item"] != "finalize_called"
        ]
        missing_all = [it["item"] for it in items if it["required"] and not it["satisfied"]]
        return {
            "contract": items,
            "missing": missing_all,
            "can_finalize": len(missing_before_finalize) == 0,
            "all_satisfied": len(missing_all) == 0,
        }

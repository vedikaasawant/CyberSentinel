from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictToolModel(BaseModel):
    """Base strict schema forbidding extra fields on all agent tool inputs and outputs."""

    model_config = ConfigDict(extra="forbid")


class ToolErrorDetail(StrictToolModel):
    """Standardized tool error payload."""

    code: Literal[
        "E_VALIDATION",
        "E_NOT_FOUND",
        "E_PRECONDITION",
        "E_POLICY_DENIED",
        "E_BUDGET",
        "E_TIMEOUT",
        "E_INTERNAL",
    ]
    message: str


class ToolEnvelope(StrictToolModel):
    """Unified Blueprint Section 8.5 tool return envelope."""

    ok: bool
    data: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    truncated: bool = False
    error: ToolErrorDetail | None = None


class T01StatusInput(StrictToolModel):
    """T01 get_investigation_status input (empty)."""


class T02GetIncidentInput(StrictToolModel):
    """T02 get_incident input (empty)."""


class T03ListEventsInput(StrictToolModel):
    """T03 list_events bounded window query."""

    kind: Literal["all", "file", "process", "heartbeat", "backup", "collector"] = "all"
    since: str | None = Field(default=None, max_length=40)
    until: str | None = Field(default=None, max_length=40)
    limit: int = Field(default=50, ge=1, le=50)
    cursor: str | None = Field(default=None, max_length=40)


class T04GetProcessContextInput(StrictToolModel):
    """T04 get_process_context bounded by event_id."""

    event_id: int = Field(ge=1)


class T05GetFileChangesInput(StrictToolModel):
    """T05 get_file_changes bounded by incident scope."""

    change_type: (
        Literal["modified", "renamed", "created", "deleted", "modified_and_renamed"] | None
    ) = None
    limit: int = Field(default=100, ge=1, le=100)
    cursor: str | None = Field(default=None, max_length=40)


class T06GetEndpointHealthInput(StrictToolModel):
    """T06 get_endpoint_health heartbeat continuity query."""

    window_min: int = Field(default=120, ge=1, le=120)


class T07GetAssetContextInput(StrictToolModel):
    """T07 get_asset_context scope lookup."""

    scope_id: str = Field(min_length=10, max_length=40)


class T08GetContextSignalsInput(StrictToolModel):
    """T08 get_context_signals input (empty)."""


class T09ListSnapshotsInput(StrictToolModel):
    """T09 list_snapshots bounded scope snapshot lookup."""

    scope_id: str = Field(min_length=10, max_length=40)
    before: str | None = Field(default=None, max_length=40)
    limit: int = Field(default=20, ge=1, le=20)


class T10VerifyBackupIntegrityInput(StrictToolModel):
    """T10 verify_backup_integrity deterministic backup verification."""

    snapshot_id: str = Field(min_length=10, max_length=40)
    depth: Literal["metadata", "sampled", "full"] = "sampled"


class T11AssessSnapshotInput(StrictToolModel):
    """T11 assess_snapshot deterministic 7-signal per-file scorer."""

    snapshot_id: str = Field(min_length=10, max_length=40)
    file_ids: list[str] = Field(min_length=1, max_length=200)


class T12CompareSnapshotInput(StrictToolModel):
    """T12 compare_snapshot_to_current hash diff tool."""

    snapshot_id: str = Field(min_length=10, max_length=40)
    limit: int = Field(default=100, ge=1, le=100)


class T13RecordFindingInput(StrictToolModel):
    """T13 record_finding append-only investigation note."""

    kind: Literal["fact", "hypothesis", "question"]
    text: str = Field(min_length=1, max_length=500)
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    hypothesis_id: str | None = Field(default=None, max_length=40)
    status: Literal["open", "supported", "refuted"] | None = None


class T14SetAssessmentInput(StrictToolModel):
    """T14 set_assessment structured classification and policy-clamped severity."""

    classification: Literal[
        "ransomware_like",
        "recovery_inhibition",
        "telemetry_gap",
        "benign_bulk_change",
        "backup_fault",
        "undetermined",
    ]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    rationale: str = Field(min_length=1, max_length=800)
    evidence_ids: list[str] = Field(min_length=2, max_length=25)
    no_recovery_reason: str | None = Field(default=None, max_length=300)


class RecoveryMappingPair(StrictToolModel):
    """Single (file_id, snapshot_id) proposal entry."""

    file_id: str = Field(min_length=10, max_length=40)
    snapshot_id: str = Field(min_length=10, max_length=40)


class T15ProposeRecoveryInput(StrictToolModel):
    """T15 propose_recovery pending approval request without execution side effects."""

    mapping: list[RecoveryMappingPair] = Field(min_length=1, max_length=200)
    rationale: str = Field(min_length=1, max_length=800)
    accept_unverified: list[str] = Field(default_factory=list, max_length=200)


class T16DraftAwarenessPosterInput(StrictToolModel):
    """T16 draft_awareness_poster safe fact-only draft generator."""

    template_id: Literal[
        "ransomware_alert",
        "backup_hygiene",
        "phishing_macro",
        "telemetry_integrity",
        "general_resilience",
    ]
    audience: Literal["all_staff", "finance", "it", "general"]
    emphasis: list[
        Literal[
            "do_not_pay",
            "report_early",
            "verify_backups",
            "keep_collector_online",
            "avoid_unknown_macros",
        ]
    ] = Field(default_factory=list, max_length=3)


class T17ExecuteApprovedActionInput(StrictToolModel):
    """T17 execute_approved_action input (strictly gated until M6 approval)."""

    approval_id: str = Field(min_length=10, max_length=40)


class T18VerifyRestorationInput(StrictToolModel):
    """T18 verify_restoration input."""

    restoration_id: str = Field(min_length=10, max_length=40)


class T19FinalizeIncidentInput(StrictToolModel):
    """T19 finalize_incident completion contract closer."""

    close_reason: Literal["resolved", "benign", "needs_human", "awaiting_approval"]
    notes: str = Field(min_length=1, max_length=1000)


class T20EscalateToHumanInput(StrictToolModel):
    """T20 escalate_to_human immediate halt & human-review escalation."""

    reason: Literal["low_confidence", "conflicting_evidence", "tool_failure", "policy_denied"]
    note: str = Field(min_length=1, max_length=300)


class AgentFinalSummary(BaseModel):
    """Concise structured final summary output by the Pydantic AI run (no CoT)."""

    model_config = ConfigDict(extra="ignore")
    classification: str
    severity: str
    confidence: str
    summary: str = Field(min_length=1, max_length=1000)
    missing_information: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    human_review_required: bool = True

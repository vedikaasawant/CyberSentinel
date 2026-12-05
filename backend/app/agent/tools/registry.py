from __future__ import annotations

from typing import Any, Literal

from pydantic_ai import RunContext, Tool

from backend.app.agent.tools.backup_tools import (
    handle_t09_list_snapshots,
    handle_t10_verify_backup_integrity,
    handle_t11_assess_snapshot,
    handle_t12_compare_snapshot,
)
from backend.app.agent.tools.common import AgentToolContext, ToolSpec, execute_tool_spec
from backend.app.agent.tools.read_tools import (
    handle_t01_status,
    handle_t02_get_incident,
    handle_t03_list_events,
    handle_t04_get_process_context,
    handle_t05_get_file_changes,
    handle_t06_get_endpoint_health,
    handle_t07_get_asset_context,
    handle_t08_get_context_signals,
)
from backend.app.agent.tools.schemas import (
    RecoveryMappingPair,
    T01StatusInput,
    T02GetIncidentInput,
    T03ListEventsInput,
    T04GetProcessContextInput,
    T05GetFileChangesInput,
    T06GetEndpointHealthInput,
    T07GetAssetContextInput,
    T08GetContextSignalsInput,
    T09ListSnapshotsInput,
    T10VerifyBackupIntegrityInput,
    T11AssessSnapshotInput,
    T12CompareSnapshotInput,
    T13RecordFindingInput,
    T14SetAssessmentInput,
    T15ProposeRecoveryInput,
    T16DraftAwarenessPosterInput,
    T17ExecuteApprovedActionInput,
    T18VerifyRestorationInput,
    T19FinalizeIncidentInput,
    T20EscalateToHumanInput,
)
from backend.app.agent.tools.write_tools import (
    handle_t13_record_finding,
    handle_t14_set_assessment,
    handle_t15_propose_recovery,
    handle_t16_draft_awareness_poster,
    handle_t17_execute_approved_action,
    handle_t18_verify_restoration,
    handle_t19_finalize_incident,
    handle_t20_escalate_to_human,
)

TOOL_REGISTRY: dict[str, ToolSpec] = {
    "get_investigation_status": ToolSpec(
        name="get_investigation_status",
        permission_class="R0",
        input_model=T01StatusInput,
        handler=handle_t01_status,
        deduplicate=False,
    ),
    "get_incident": ToolSpec(
        name="get_incident",
        permission_class="R0",
        input_model=T02GetIncidentInput,
        handler=handle_t02_get_incident,
    ),
    "list_events": ToolSpec(
        name="list_events",
        permission_class="R0",
        input_model=T03ListEventsInput,
        handler=handle_t03_list_events,
    ),
    "get_process_context": ToolSpec(
        name="get_process_context",
        permission_class="R0",
        input_model=T04GetProcessContextInput,
        handler=handle_t04_get_process_context,
    ),
    "get_file_changes": ToolSpec(
        name="get_file_changes",
        permission_class="R0",
        input_model=T05GetFileChangesInput,
        handler=handle_t05_get_file_changes,
    ),
    "get_endpoint_health": ToolSpec(
        name="get_endpoint_health",
        permission_class="R0",
        input_model=T06GetEndpointHealthInput,
        handler=handle_t06_get_endpoint_health,
    ),
    "get_asset_context": ToolSpec(
        name="get_asset_context",
        permission_class="R0",
        input_model=T07GetAssetContextInput,
        handler=handle_t07_get_asset_context,
    ),
    "get_context_signals": ToolSpec(
        name="get_context_signals",
        permission_class="R0",
        input_model=T08GetContextSignalsInput,
        handler=handle_t08_get_context_signals,
    ),
    "list_snapshots": ToolSpec(
        name="list_snapshots",
        permission_class="R0",
        input_model=T09ListSnapshotsInput,
        handler=handle_t09_list_snapshots,
    ),
    "verify_backup_integrity": ToolSpec(
        name="verify_backup_integrity",
        permission_class="R0",
        input_model=T10VerifyBackupIntegrityInput,
        handler=handle_t10_verify_backup_integrity,
        timeout_s=60.0,
    ),
    "assess_snapshot": ToolSpec(
        name="assess_snapshot",
        permission_class="R0",
        input_model=T11AssessSnapshotInput,
        handler=handle_t11_assess_snapshot,
    ),
    "compare_snapshot_to_current": ToolSpec(
        name="compare_snapshot_to_current",
        permission_class="R0",
        input_model=T12CompareSnapshotInput,
        handler=handle_t12_compare_snapshot,
    ),
    "record_finding": ToolSpec(
        name="record_finding",
        permission_class="W1",
        input_model=T13RecordFindingInput,
        handler=handle_t13_record_finding,
    ),
    "set_assessment": ToolSpec(
        name="set_assessment",
        permission_class="W1",
        input_model=T14SetAssessmentInput,
        handler=handle_t14_set_assessment,
    ),
    "propose_recovery": ToolSpec(
        name="propose_recovery",
        permission_class="P2",
        input_model=T15ProposeRecoveryInput,
        handler=handle_t15_propose_recovery,
    ),
    "draft_awareness_poster": ToolSpec(
        name="draft_awareness_poster",
        permission_class="P2",
        input_model=T16DraftAwarenessPosterInput,
        handler=handle_t16_draft_awareness_poster,
    ),
    "execute_approved_action": ToolSpec(
        name="execute_approved_action",
        permission_class="X3",
        input_model=T17ExecuteApprovedActionInput,
        handler=handle_t17_execute_approved_action,
    ),
    "verify_restoration": ToolSpec(
        name="verify_restoration",
        permission_class="R0",
        input_model=T18VerifyRestorationInput,
        handler=handle_t18_verify_restoration,
    ),
    "finalize_incident": ToolSpec(
        name="finalize_incident",
        permission_class="W1",
        input_model=T19FinalizeIncidentInput,
        handler=handle_t19_finalize_incident,
    ),
    "escalate_to_human": ToolSpec(
        name="escalate_to_human",
        permission_class="W1",
        input_model=T20EscalateToHumanInput,
        handler=handle_t20_escalate_to_human,
    ),
}


def dispatch_tool_call(
    ctx: AgentToolContext,
    tool_name: str,
    raw_args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dispatch a tool call by registered name through the full policy & budget gate."""
    spec = TOOL_REGISTRY.get(tool_name)
    if spec is None:
        return {
            "ok": False,
            "data": {},
            "evidence_ids": [],
            "warnings": [],
            "truncated": False,
            "error": {
                "code": "E_POLICY_DENIED",
                "message": f"Unknown tool '{tool_name}' rejected by registry.",
            },
        }
    return execute_tool_spec(ctx, spec, dict(raw_args or {})).model_dump()


def build_investigation_pydantic_tools() -> list[Tool[AgentToolContext]]:
    """Build typed Pydantic AI Tool wrappers for M5 investigation/reinvestigate runs."""

    def get_investigation_status(ctx: RunContext[AgentToolContext]) -> dict[str, Any]:
        """Return completion contract items still required and remaining step/time/token budgets."""
        return dispatch_tool_call(ctx.deps, "get_investigation_status", {})

    def get_incident(ctx: RunContext[AgentToolContext]) -> dict[str, Any]:
        """Get incident category, rule severity, endpoint metadata, and triggered detections."""
        return dispatch_tool_call(ctx.deps, "get_incident", {})

    def list_events(
        ctx: RunContext[AgentToolContext],
        kind: Literal["all", "file", "process", "heartbeat", "backup", "collector"] = "all",
        since: str | None = None,
        until: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List bounded sanitized telemetry events on the incident endpoint (max 2h window)."""
        return dispatch_tool_call(
            ctx.deps,
            "list_events",
            {"kind": kind, "since": since, "until": until, "limit": limit, "cursor": cursor},
        )

    def get_process_context(
        ctx: RunContext[AgentToolContext],
        event_id: int,
    ) -> dict[str, Any]:
        """Inspect a process_start telemetry event belonging to this incident's endpoint."""
        return dispatch_tool_call(ctx.deps, "get_process_context", {"event_id": event_id})

    def get_file_changes(
        ctx: RunContext[AgentToolContext],
        change_type: (
            Literal["modified", "renamed", "created", "deleted", "modified_and_renamed"] | None
        ) = None,
        limit: int = 100,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve affected files (with file_id, lineage, entropy, taint) in the incident scope."""
        return dispatch_tool_call(
            ctx.deps,
            "get_file_changes",
            {"change_type": change_type, "limit": limit, "cursor": cursor},
        )

    def get_endpoint_health(
        ctx: RunContext[AgentToolContext],
        window_min: int = 120,
    ) -> dict[str, Any]:
        """Get expected vs received heartbeats, collector restarts, and R7 gaps."""
        return dispatch_tool_call(ctx.deps, "get_endpoint_health", {"window_min": window_min})

    def get_asset_context(
        ctx: RunContext[AgentToolContext],
        scope_id: str,
    ) -> dict[str, Any]:
        """Get protected scope criticality, protected file count, and latest backup status."""
        return dispatch_tool_call(ctx.deps, "get_asset_context", {"scope_id": scope_id})

    def get_context_signals(ctx: RunContext[AgentToolContext]) -> dict[str, Any]:
        """Compute deterministic context signals (canary, ext, entropy, taint)."""
        return dispatch_tool_call(ctx.deps, "get_context_signals", {})

    def list_snapshots(
        ctx: RunContext[AgentToolContext],
        scope_id: str,
        before: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """List complete backup snapshots for scope_id with overlap & heartbeat continuity info."""
        return dispatch_tool_call(
            ctx.deps, "list_snapshots", {"scope_id": scope_id, "before": before, "limit": limit}
        )

    def verify_backup_integrity(
        ctx: RunContext[AgentToolContext],
        snapshot_id: str,
        depth: Literal["metadata", "sampled", "full"] = "sampled",
    ) -> dict[str, Any]:
        """Run deterministic metadata, sampled, or full verification on snapshot_id."""
        return dispatch_tool_call(
            ctx.deps, "verify_backup_integrity", {"snapshot_id": snapshot_id, "depth": depth}
        )

    def assess_snapshot(
        ctx: RunContext[AgentToolContext],
        snapshot_id: str,
        file_ids: list[str],
    ) -> dict[str, Any]:
        """Evaluate 7 deterministic evidence signals (T,L,S,E,X,H,D) per (file_id, snapshot_id)."""
        return dispatch_tool_call(
            ctx.deps, "assess_snapshot", {"snapshot_id": snapshot_id, "file_ids": file_ids}
        )

    def compare_snapshot_to_current(
        ctx: RunContext[AgentToolContext],
        snapshot_id: str,
        limit: int = 100,
    ) -> dict[str, Any]:
        """Compare hashes in snapshot_id against current files in SandboxFS."""
        return dispatch_tool_call(
            ctx.deps,
            "compare_snapshot_to_current",
            {"snapshot_id": snapshot_id, "limit": limit},
        )

    def record_finding(
        ctx: RunContext[AgentToolContext],
        kind: Literal["fact", "hypothesis", "question"],
        text: str,
        evidence_ids: list[str] | None = None,
        hypothesis_id: str | None = None,
        status: Literal["open", "supported", "refuted"] | None = None,
    ) -> dict[str, Any]:
        """Record an evidence-cited fact, hypothesis update, or open question."""
        return dispatch_tool_call(
            ctx.deps,
            "record_finding",
            {
                "kind": kind,
                "text": text,
                "evidence_ids": evidence_ids or [],
                "hypothesis_id": hypothesis_id,
                "status": status,
            },
        )

    def set_assessment(
        ctx: RunContext[AgentToolContext],
        classification: Literal[
            "ransomware_like",
            "recovery_inhibition",
            "telemetry_gap",
            "benign_bulk_change",
            "backup_fault",
            "undetermined",
        ],
        severity: Literal["low", "medium", "high", "critical"],
        confidence: Literal["low", "medium", "high"],
        rationale: str,
        evidence_ids: list[str],
        no_recovery_reason: str | None = None,
    ) -> dict[str, Any]:
        """Record classification, policy-clamped severity, confidence, and >=2 evidence IDs."""
        return dispatch_tool_call(
            ctx.deps,
            "set_assessment",
            {
                "classification": classification,
                "severity": severity,
                "confidence": confidence,
                "rationale": rationale,
                "evidence_ids": evidence_ids,
                "no_recovery_reason": no_recovery_reason,
            },
        )

    def propose_recovery(
        ctx: RunContext[AgentToolContext],
        mapping: list[RecoveryMappingPair],
        rationale: str,
        accept_unverified: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create policy-checked recovery proposal & pending approval (no execution)."""
        return dispatch_tool_call(
            ctx.deps,
            "propose_recovery",
            {
                "mapping": [m.model_dump() for m in mapping],
                "rationale": rationale,
                "accept_unverified": accept_unverified or [],
            },
        )

    def draft_awareness_poster(
        ctx: RunContext[AgentToolContext],
        template_id: Literal[
            "ransomware_alert",
            "backup_hygiene",
            "phishing_macro",
            "telemetry_integrity",
            "general_resilience",
        ],
        audience: Literal["all_staff", "finance", "it", "general"],
        emphasis: list[
            Literal[
                "do_not_pay",
                "report_early",
                "verify_backups",
                "keep_collector_online",
                "avoid_unknown_macros",
            ]
        ]
        | None = None,
    ) -> dict[str, Any]:
        """Create a safe fact-only draft awareness poster topic (publishing requires approval)."""
        return dispatch_tool_call(
            ctx.deps,
            "draft_awareness_poster",
            {"template_id": template_id, "audience": audience, "emphasis": emphasis or []},
        )

    def finalize_incident(
        ctx: RunContext[AgentToolContext],
        close_reason: Literal["resolved", "benign", "needs_human", "awaiting_approval"],
        notes: str,
    ) -> dict[str, Any]:
        """Finalize the investigation after all required completion contract items are satisfied."""
        return dispatch_tool_call(
            ctx.deps,
            "finalize_incident",
            {"close_reason": close_reason, "notes": notes},
        )

    def escalate_to_human(
        ctx: RunContext[AgentToolContext],
        reason: Literal["low_confidence", "conflicting_evidence", "tool_failure", "policy_denied"],
        note: str,
    ) -> dict[str, Any]:
        """Escalate immediately to human review (sets status to needs_human)."""
        return dispatch_tool_call(ctx.deps, "escalate_to_human", {"reason": reason, "note": note})

    fns = [
        get_investigation_status,
        get_incident,
        list_events,
        get_process_context,
        get_file_changes,
        get_endpoint_health,
        get_asset_context,
        get_context_signals,
        list_snapshots,
        verify_backup_integrity,
        assess_snapshot,
        compare_snapshot_to_current,
        record_finding,
        set_assessment,
        propose_recovery,
        draft_awareness_poster,
        finalize_incident,
        escalate_to_human,
    ]
    return [Tool(fn, takes_ctx=True) for fn in fns]

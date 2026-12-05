from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.agent.contract import CompletionContract
from backend.app.backup.restore import build_canonical_restore_plan
from backend.app.backup.scoring import (
    FileSnapshotAssessment,
    assess_snapshot,
    compute_recommendation_confidence,
)
from backend.app.detect.severity import SEVERITY_ORDER
from backend.app.incidents.evidence import identify_affected_files

INVESTIGATION_ALLOWED_TOOLS: frozenset[str] = frozenset(
    {
        "get_investigation_status",
        "get_incident",
        "list_events",
        "get_process_context",
        "get_file_changes",
        "get_endpoint_health",
        "get_asset_context",
        "get_context_signals",
        "list_snapshots",
        "verify_backup_integrity",
        "assess_snapshot",
        "compare_snapshot_to_current",
        "record_finding",
        "set_assessment",
        "propose_recovery",
        "draft_awareness_poster",
        "finalize_incident",
        "escalate_to_human",
    }
)

RESUME_ALLOWED_TOOLS: frozenset[str] = INVESTIGATION_ALLOWED_TOOLS | frozenset(
    {"execute_approved_action", "verify_restoration"}
)

VERIFY_RESTORE_TOOLS: frozenset[str] = frozenset(
    {
        "get_investigation_status",
        "get_incident",
        "verify_restoration",
        "finalize_incident",
        "escalate_to_human",
    }
)

ORDERED_SEVERITIES = ("info", "low", "medium", "high", "critical")


def allowed_tools_for_job(job_type: str) -> frozenset[str]:
    """Return strict tool allowlist for the active job type."""
    if job_type in ("investigate", "reinvestigate"):
        return INVESTIGATION_ALLOWED_TOOLS
    if job_type == "resume_after_approval":
        return RESUME_ALLOWED_TOOLS
    if job_type == "verify_restore":
        return VERIFY_RESTORE_TOOLS
    return frozenset()


@dataclass(frozen=True, slots=True)
class PolicyVerdict:
    """Deterministic allow/deny decision produced outside the model."""

    allowed: bool
    decision: str  # "allowed" | "denied"
    error_code: str | None = None
    reason: str | None = None


def check_tool_allowed_for_job(tool_name: str, job_type: str) -> PolicyVerdict:
    """Enforce job-type tool registry boundary."""
    if tool_name not in allowed_tools_for_job(job_type):
        return PolicyVerdict(
            allowed=False,
            decision="denied",
            error_code="E_POLICY_DENIED",
            reason=f"Tool '{tool_name}' is not allowed for job_type '{job_type}'.",
        )
    return PolicyVerdict(allowed=True, decision="allowed")


def verify_incident_evidence_ids(
    session: Session,
    *,
    incident_id: str,
    evidence_ids: list[str],
) -> tuple[bool, list[str]]:
    """Verify every cited evidence ID exists in SQLite and belongs to this incident."""
    if not evidence_ids:
        return False, ["No evidence IDs provided."]
    rows = session.execute(
        text("SELECT id FROM incident_evidence WHERE incident_id = :iid"),
        {"iid": incident_id},
    ).fetchall()
    valid_set = {str(r[0]) for r in rows}
    invalid = [eid for eid in evidence_ids if eid not in valid_set]
    return len(invalid) == 0, invalid


def verify_scope_belongs_to_incident(
    session: Session,
    *,
    incident_id: str,
    scope_id: str,
) -> PolicyVerdict:
    """Confirm scope_id belongs to the incident's endpoint."""
    row = session.execute(
        text(
            """
            SELECT ps.id
            FROM protected_scopes ps
            JOIN incidents i ON i.endpoint_id = ps.endpoint_id
            WHERE i.id = :iid AND ps.id = :sid
            """
        ),
        {"iid": incident_id, "sid": scope_id},
    ).first()
    if row is None:
        return PolicyVerdict(
            allowed=False,
            decision="denied",
            error_code="E_POLICY_DENIED",
            reason=f"Scope '{scope_id}' does not belong to incident '{incident_id}'.",
        )
    return PolicyVerdict(allowed=True, decision="allowed")


def verify_event_belongs_to_incident(
    session: Session,
    *,
    incident_id: str,
    event_id: int,
) -> PolicyVerdict:
    """Confirm telemetry event_id belongs to the incident's endpoint."""
    row = session.execute(
        text(
            """
            SELECT te.id
            FROM telemetry_events te
            JOIN incidents i ON i.endpoint_id = te.endpoint_id
            WHERE i.id = :iid AND te.id = :eid
            """
        ),
        {"iid": incident_id, "eid": event_id},
    ).first()
    if row is None:
        return PolicyVerdict(
            allowed=False,
            decision="denied",
            error_code="E_POLICY_DENIED",
            reason=f"Event '{event_id}' does not belong to incident '{incident_id}'.",
        )
    return PolicyVerdict(allowed=True, decision="allowed")


def verify_snapshot_belongs_to_incident(
    session: Session,
    *,
    incident_id: str,
    snapshot_id: str,
    require_complete: bool = True,
) -> PolicyVerdict:
    """Confirm snapshot_id belongs to the incident's endpoint/scope and optionally is complete."""
    row = session.execute(
        text(
            """
            SELECT bs.status
            FROM backup_snapshots bs
            JOIN protected_scopes ps ON ps.id = bs.scope_id
            JOIN incidents i ON i.endpoint_id = ps.endpoint_id
            WHERE i.id = :iid AND bs.id = :sid
            """
        ),
        {"iid": incident_id, "sid": snapshot_id},
    ).first()
    if row is None:
        return PolicyVerdict(
            allowed=False,
            decision="denied",
            error_code="E_POLICY_DENIED",
            reason=f"Snapshot '{snapshot_id}' is outside incident '{incident_id}' scope.",
        )
    if require_complete and str(row[0]) != "complete":
        return PolicyVerdict(
            allowed=False,
            decision="denied",
            error_code="E_PRECONDITION",
            reason=f"Snapshot '{snapshot_id}' status is '{row[0]}', expected 'complete'.",
        )
    return PolicyVerdict(allowed=True, decision="allowed")


def clamp_assessment_severity(
    session: Session,
    *,
    incident_id: str,
    proposed_severity: str,
) -> tuple[str, str | None]:
    """Enforce Section 8.5 T14 severity clamp (<=1 step, >=floor, critical >=2 families)."""
    row = session.execute(
        text("SELECT rule_severity FROM incidents WHERE id = :iid"),
        {"iid": incident_id},
    ).first()
    if row is None:
        return proposed_severity, None
    rule_sev = str(row[0])
    rule_idx = SEVERITY_ORDER.get(rule_sev, 1)
    prop_idx = SEVERITY_ORDER.get(proposed_severity, rule_idx)

    # Check distinct rule/signal families fired on this incident
    fam_rows = session.execute(
        text(
            """
            SELECT DISTINCT dr.family
            FROM detections d
            JOIN detection_rules dr ON dr.id = d.rule_id
            WHERE d.incident_id = :iid AND dr.family != 'injection_marker'
            """
        ),
        {"iid": incident_id},
    ).fetchall()
    family_count = len(fam_rows)

    reasons: list[str] = []
    clamped_idx = prop_idx

    if clamped_idx < rule_idx:
        clamped_idx = rule_idx
        reasons.append(f"Clamped up to rule floor '{rule_sev}'.")

    if clamped_idx - rule_idx > 1:
        clamped_idx = rule_idx + 1
        reasons.append(
            f"Clamped delta to +1 level above rule severity ('{ORDERED_SEVERITIES[clamped_idx]}')."
        )

    if clamped_idx == SEVERITY_ORDER["critical"] and family_count < 2:
        clamped_idx = SEVERITY_ORDER["high"]
        if clamped_idx < rule_idx:
            clamped_idx = rule_idx
        reasons.append("Critical severity requires >= 2 independent signal families.")

    applied = ORDERED_SEVERITIES[clamped_idx]
    return applied, (" ".join(reasons) if reasons else None)


def validate_propose_recovery_policy(
    session: Session,
    *,
    incident_id: str,
    contract: CompletionContract,
    mapping: list[dict[str, str]],
    accept_unverified: list[str],
) -> tuple[bool, str | None, str | None, dict[str, Any]]:
    """Enforce deterministic T15 policy checks, including eligible S05 mixed-snapshot plans."""
    if not contract.assessment_recorded:
        return (
            False,
            "E_PRECONDITION",
            "Cannot propose recovery before set_assessment has succeeded.",
            {},
        )
    if contract.available_snapshots_count > 0 and not contract.assessed_snapshot_ids:
        return (
            False,
            "E_PRECONDITION",
            "Cannot propose recovery before assess_snapshot has been called.",
            {},
        )
    if not mapping:
        return False, "E_VALIDATION", "Recovery mapping cannot be empty.", {}

    affected = identify_affected_files(session, incident_id)
    affected_by_id = {f.file_id: f for f in affected.items if f.file_id is not None}
    if not affected_by_id:
        return (
            False,
            "E_PRECONDITION",
            "No affected baseline files identified for restoration.",
            {},
        )

    # Check duplicate file_ids in mapping and verify every file_id belongs to affected set
    seen_fids: set[str] = set()
    by_snapshot: dict[str, list[str]] = {}
    for entry in mapping:
        fid = entry["file_id"]
        sid = entry["snapshot_id"]
        if fid in seen_fids:
            return False, "E_VALIDATION", f"Duplicate file_id '{fid}' in recovery mapping.", {}
        if fid not in affected_by_id:
            return (
                False,
                "E_POLICY_DENIED",
                f"File '{fid}' is not in this incident's affected file set.",
                {},
            )
        sv = verify_snapshot_belongs_to_incident(
            session, incident_id=incident_id, snapshot_id=sid, require_complete=True
        )
        if not sv.allowed:
            return False, sv.error_code, sv.reason, {}
        seen_fids.add(fid)
        by_snapshot.setdefault(sid, []).append(fid)

    # Gather incident temporal boundary & post-incident hashes for deterministic assess_snapshot
    inc_row = session.execute(
        text(
            "SELECT endpoint_id, scope_id, first_suspicious_at, detected_at "
            "FROM incidents WHERE id = :iid"
        ),
        {"iid": incident_id},
    ).first()
    if inc_row is None:
        return False, "E_NOT_FOUND", "Incident not found.", {}
    ep_id, scope_id, first_susp, detected_at = (
        str(inc_row[0]),
        str(inc_row[1] or ""),
        str(inc_row[2] or inc_row[3]),
        str(inc_row[3]),
    )
    _ = detected_at

    post_hashes = {
        str(r[0])
        for r in session.execute(
            text(
                """
                SELECT fc.new_sha256
                FROM file_changes fc
                JOIN file_baselines fb ON fb.id = fc.file_id
                WHERE fb.scope_id = :sid AND fc.new_sha256 IS NOT NULL AND fc.ts >= :fts
                """
            ),
            {"sid": scope_id, "fts": first_susp},
        ).fetchall()
    }

    accepted_unv_set = set(accept_unverified)
    chosen_assessments: list[tuple[FileSnapshotAssessment, str]] = []
    plan_items: list[dict[str, Any]] = []
    recommendation_items: list[dict[str, Any]] = []
    uncertainties: list[str] = []
    snap_completed_times: list[str] = []

    ep_row = session.execute(
        text("SELECT sandbox_root FROM endpoints WHERE id = :ep"), {"ep": ep_id}
    ).first()
    sandbox_root = str(ep_row[0]) if ep_row else ""

    for sid, fids in by_snapshot.items():
        res = assess_snapshot(
            session,
            snapshot_id=sid,
            file_ids=fids,
            first_suspicious_at=first_susp,
            post_incident_hashes=post_hashes,
        )
        contract.assessed_snapshot_ids.add(sid)
        for u in res.uncertainties:
            if u not in uncertainties:
                uncertainties.append(u)

        by_fid_assess = {a.file_id: a for a in res.per_file}
        for fid in fids:
            assess = by_fid_assess.get(fid)
            if assess is None:
                return (
                    False,
                    "E_NOT_FOUND",
                    f"File '{fid}' does not exist in snapshot '{sid}' manifest.",
                    {},
                )
            if assess.verdict == "suspect":
                return (
                    False,
                    "E_POLICY_DENIED",
                    f"Refused snapshot '{sid}' for '{fid}': deterministic verdict is 'suspect'.",
                    {},
                )
            if assess.verdict == "unverified" and fid not in accepted_unv_set:
                return (
                    False,
                    "E_POLICY_DENIED",
                    f"File '{fid}' in snapshot '{sid}' is 'unverified'; list in "
                    "accept_unverified to override.",
                    {},
                )

            man = session.execute(
                text(
                    """
                    SELECT bmf.rel_path, bmf.sha256, bmf.object_rel_path, bs.completed_at
                    FROM backup_manifest_files bmf
                    JOIN backup_snapshots bs ON bs.id = bmf.snapshot_id
                    WHERE bmf.snapshot_id = :sid AND bmf.file_id = :fid
                    """
                ),
                {"sid": sid, "fid": fid},
            ).first()
            if man is None:
                return False, "E_NOT_FOUND", "Manifest entry missing.", {}

            chosen_assessments.append((assess, res.integrity_status))
            snap_completed_times.append(str(man[3]))
            plan_items.append(
                {
                    "file_id": fid,
                    "snapshot_id": sid,
                    "target_rel_path": str(man[0]),
                    "expected_sha256": str(man[1]),
                    "object_rel_path": str(man[2]),
                }
            )
            recommendation_items.append(
                {
                    "file_id": fid,
                    "snapshot_id": sid,
                    "verdict": assess.verdict,
                    "score": assess.score,
                    "signals": {
                        k: {"state": v.state, "weight": v.weight, "reason": v.reason}
                        for k, v in assess.signals.items()
                    },
                    "accepted_unverified": 1 if (assess.verdict == "unverified") else 0,
                }
            )

    overall_conf = compute_recommendation_confidence(
        chosen_assessments, accepted_unverified=accepted_unv_set
    )
    plan, plan_hash = build_canonical_restore_plan(
        incident_id=incident_id,
        sandbox_root=sandbox_root,
        items=plan_items,
    )

    return (
        True,
        None,
        None,
        {
            "plan": plan,
            "plan_hash": plan_hash,
            "mixed_snapshots": len(by_snapshot) > 1,
            "snapshot_ids_used": sorted(by_snapshot.keys()),
            "overall_confidence": overall_conf,
            "uncertainties": uncertainties,
            "items": recommendation_items,
            "snapshot_completed_times": snap_completed_times,
            "first_suspicious_at": first_susp,
        },
    )

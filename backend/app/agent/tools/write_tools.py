from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.agent.policy import (
    clamp_assessment_severity,
    validate_propose_recovery_policy,
    verify_incident_evidence_ids,
)
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.schemas import (
    T13RecordFindingInput,
    T14SetAssessmentInput,
    T15ProposeRecoveryInput,
    T16DraftAwarenessPosterInput,
    T17ExecuteApprovedActionInput,
    T18VerifyRestorationInput,
    T19FinalizeIncidentInput,
    T20EscalateToHumanInput,
    ToolEnvelope,
    ToolErrorDetail,
)
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json
from backend.app.core.ids import new_ulid
from backend.app.core.sanitize import sanitize_untrusted_text, scan_injection_markers
from backend.app.core.time import format_utc_iso, parse_utc_iso, utc_now_iso
from backend.app.incidents.evidence import store_evidence_item
from backend.app.incidents.manager import transition_incident_status
from backend.app.reports.facts import persist_incident_report


def handle_t13_record_finding(
    ctx: AgentToolContext,
    session: Session,
    args: T13RecordFindingInput,
) -> ToolEnvelope:
    """T13 record_finding (W1): append evidence-backed finding, hypothesis, or open question."""
    if args.evidence_ids:
        ok_ev, bad_ids = verify_incident_evidence_ids(
            session, incident_id=ctx.incident_id, evidence_ids=args.evidence_ids
        )
        if not ok_ev:
            return ToolEnvelope(
                ok=False,
                error=ToolErrorDetail(
                    code="E_NOT_FOUND",
                    message=f"Evidence ID(s) do not belong to this incident: {bad_ids}",
                ),
            )

    clean_text = sanitize_untrusted_text(args.text, max_len=500)
    finding_id = new_ulid()
    entry = {
        "finding_id": finding_id,
        "kind": args.kind,
        "text": clean_text.text,
        "evidence_ids": list(args.evidence_ids),
        "hypothesis_id": args.hypothesis_id,
        "status": args.status,
        "provenance": {
            "origin_table": "incident_evidence",
            "origin_ids": list(args.evidence_ids),
            "epistemic_status": "inferred" if args.kind != "fact" else "observed",
        },
    }
    ev_id = store_evidence_item(
        session,
        incident_id=ctx.incident_id,
        kind="finding",
        source="agent",
        tainted=clean_text.tainted,
        content=entry,
    )
    if args.kind == "hypothesis":
        ctx.memory.hypotheses.append(entry)
    elif args.kind == "question":
        ctx.memory.open_questions.append(clean_text.text)
    else:
        ctx.memory.findings.append(entry)

    return ToolEnvelope(
        ok=True,
        data={"finding_id": finding_id, "stored_evidence_id": ev_id},
        evidence_ids=[ev_id],
    )


def handle_t14_set_assessment(
    ctx: AgentToolContext,
    session: Session,
    args: T14SetAssessmentInput,
) -> ToolEnvelope:
    """T14 set_assessment (W1): record classification & severity clamped by policy engine."""
    ok_ev, bad_ids = verify_incident_evidence_ids(
        session, incident_id=ctx.incident_id, evidence_ids=args.evidence_ids
    )
    if not ok_ev:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_NOT_FOUND",
                message=f"Assessment evidence ID(s) invalid for incident: {bad_ids}",
            ),
        )

    applied_sev, clamp_reason = clamp_assessment_severity(
        session, incident_id=ctx.incident_id, proposed_severity=args.severity
    )
    clean_rationale = sanitize_untrusted_text(args.rationale, max_len=800).text
    assessment_id = new_ulid()
    assessment_doc = {
        "assessment_id": assessment_id,
        "classification": args.classification,
        "proposed_severity": args.severity,
        "severity": applied_sev,
        "clamp_reason": clamp_reason,
        "confidence": args.confidence,
        "rationale_untrusted": clean_rationale,
        "evidence_ids": list(args.evidence_ids),
        "no_recovery_reason": args.no_recovery_reason,
    }
    session.execute(
        text(
            """
            UPDATE incidents
            SET category = :cat,
                final_severity = :fsev,
                confidence = :conf,
                analysis_mode = 'agent',
                assessment_json = :aj
            WHERE id = :iid
            """
        ),
        {
            "cat": args.classification,
            "fsev": applied_sev,
            "conf": args.confidence,
            "aj": canonical_json(assessment_doc),
            "iid": ctx.incident_id,
        },
    )
    ev_id = store_evidence_item(
        session,
        incident_id=ctx.incident_id,
        kind="finding",
        source="agent",
        tainted=bool(scan_injection_markers(args.rationale)),
        content={
            "assessment_id": assessment_id,
            **assessment_doc,
            "provenance": {
                "origin_table": "incident_evidence",
                "origin_ids": list(args.evidence_ids),
                "epistemic_status": "inferred",
            },
        },
    )

    ctx.contract.classification = args.classification
    ctx.contract.assessment_recorded = True
    ctx.contract.assessment_evidence_count = len(set(args.evidence_ids))
    if args.no_recovery_reason:
        ctx.contract.no_proposal_reason = args.no_recovery_reason
    ctx.memory.assessment = assessment_doc

    return ToolEnvelope(
        ok=True,
        data={
            "assessment_id": assessment_id,
            "applied_severity": applied_sev,
            "clamp_reason": clamp_reason,
        },
        evidence_ids=[ev_id],
    )


def handle_t15_propose_recovery(
    ctx: AgentToolContext,
    session: Session,
    args: T15ProposeRecoveryInput,
) -> ToolEnvelope:
    """T15 propose_recovery (P2): policy-validated pending restore proposal without execution."""
    mapping_dicts = [{"file_id": m.file_id, "snapshot_id": m.snapshot_id} for m in args.mapping]
    ok, err_code, err_msg, validated = validate_propose_recovery_policy(
        session,
        incident_id=ctx.incident_id,
        contract=ctx.contract,
        mapping=mapping_dicts,
        accept_unverified=list(args.accept_unverified),
    )
    if not ok:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code=err_code or "E_POLICY_DENIED",  # type: ignore[arg-type]
                message=err_msg or "Recovery proposal denied.",
            ),
        )

    plan = validated["plan"]
    plan_hash = validated["plan_hash"]
    overall_conf = validated["overall_confidence"]
    uncertainties = validated["uncertainties"]
    rec_items = validated["items"]
    first_susp = validated["first_suspicious_at"]
    comp_times = validated["snapshot_completed_times"]

    rpo_est = (
        max(
            0,
            int(
                max(
                    (parse_utc_iso(first_susp) - parse_utc_iso(t)).total_seconds()
                    for t in comp_times
                )
            ),
        )
        if comp_times
        else None
    )

    session.execute(
        text(
            "UPDATE recovery_recommendations SET status = 'superseded' "
            "WHERE incident_id = :iid AND status = 'proposed'"
        ),
        {"iid": ctx.incident_id},
    )
    session.execute(
        text(
            "UPDATE approval_requests SET status = 'invalidated' "
            "WHERE incident_id = :iid AND kind = 'restore' AND status = 'pending'"
        ),
        {"iid": ctx.incident_id},
    )

    rec_id = new_ulid()
    appr_id = new_ulid()
    now_iso = utc_now_iso()
    expires_at = format_utc_iso(datetime.now(UTC) + timedelta(minutes=30))
    plan_json_str = canonical_json(plan)
    clean_rat = sanitize_untrusted_text(args.rationale, max_len=800).text

    session.execute(
        text(
            """
            INSERT INTO recovery_recommendations (
              id, incident_id, investigation_id, status, overall_confidence,
              rationale_untrusted, uncertainties_json, plan_json, plan_hash,
              rpo_estimate_s, created_at
            )
            VALUES (
              :id, :iid, :inv_id, 'proposed', :conf,
              :rat, :unc, :pj, :ph, :rpo, :now
            )
            """
        ),
        {
            "id": rec_id,
            "iid": ctx.incident_id,
            "inv_id": ctx.investigation_id,
            "conf": overall_conf,
            "rat": clean_rat,
            "unc": canonical_json(uncertainties),
            "pj": plan_json_str,
            "ph": plan_hash,
            "rpo": rpo_est,
            "now": now_iso,
        },
    )
    for item in rec_items:
        session.execute(
            text(
                """
                INSERT INTO recommendation_items (
                  id, recommendation_id, file_id, snapshot_id,
                  verdict, score, signals_json, accepted_unverified
                )
                VALUES (:id, :rid, :fid, :sid, :v, :sc, :sj, :au)
                """
            ),
            {
                "id": new_ulid(),
                "rid": rec_id,
                "fid": item["file_id"],
                "sid": item["snapshot_id"],
                "v": item["verdict"],
                "sc": item["score"],
                "sj": canonical_json(item["signals"]),
                "au": item["accepted_unverified"],
            },
        )

    session.execute(
        text(
            """
            INSERT INTO approval_requests (
              id, kind, incident_id, subject_id, plan_json, plan_hash,
              status, requested_by, restore_mode, expires_at, created_at
            )
            VALUES (
              :id, 'restore', :iid, :subj, :pj, :ph,
              'pending', 'agent', 'in_place', :exp, :now
            )
            """
        ),
        {
            "id": appr_id,
            "iid": ctx.incident_id,
            "subj": rec_id,
            "pj": plan_json_str,
            "ph": plan_hash,
            "exp": expires_at,
            "now": now_iso,
        },
    )

    transition_incident_status(session, incident_id=ctx.incident_id, target_status="recommending")
    transition_incident_status(
        session, incident_id=ctx.incident_id, target_status="awaiting_approval"
    )
    ctx.contract.recovery_proposal_id = rec_id
    ctx.memory.recommendation_id = rec_id
    ctx.memory.approval_id = appr_id

    if ctx.sse_hub is not None:
        ctx.sse_hub.publish(
            "recommendation.ready",
            {
                "incident_id": ctx.incident_id,
                "recommendation_id": rec_id,
                "confidence": overall_conf,
            },
        )
        ctx.sse_hub.publish(
            "approval.requested",
            {"approval_id": appr_id, "kind": "restore", "status": "pending"},
        )

    return ToolEnvelope(
        ok=True,
        data={
            "recommendation_id": rec_id,
            "approval_id": appr_id,
            "plan_hash": plan_hash,
            "confidence": overall_conf,
            "uncertainties": uncertainties,
            "rpo_s_estimate": rpo_est,
            "mixed_snapshots": validated["mixed_snapshots"],
        },
    )


def handle_t16_draft_awareness_poster(
    ctx: AgentToolContext,
    session: Session,
    args: T16DraftAwarenessPosterInput,
) -> ToolEnvelope:
    """T16 draft_awareness_poster (P2): create a strictly fact-only draft awareness topic."""
    inc = session.execute(
        text(
            "SELECT category, COALESCE(final_severity, rule_severity) "
            "FROM incidents WHERE id = :iid"
        ),
        {"iid": ctx.incident_id},
    ).first()
    cat = str(inc[0]) if inc else "undetermined"
    sev = str(inc[1]) if inc else "medium"

    do_list_map = {
        "do_not_pay": "Do not pay ransomware demands or follow ransom notes.",
        "report_early": "Report suspicious file changes or unknown pop-ups immediately.",
        "verify_backups": "Confirm verified offline/clean backups before attempting recovery.",
        "keep_collector_online": (
            "Never stop endpoint monitoring services; report telemetry interruptions."
        ),
        "avoid_unknown_macros": "Do not enable macros or execute unknown script attachments.",
    }
    selected_do = [do_list_map[e] for e in args.emphasis] or [
        "Report unusual bulk file renames or encryption activity immediately.",
        "Avoid opening unverified attachments or running unfamiliar scripts.",
    ]
    content = {
        "headline": f"Security Awareness Brief: {cat.replace('_', ' ').title()}",
        "what_happened": f"A synthetic {sev}-severity {cat} incident was investigated locally.",
        "do_list": selected_do,
        "micro_action": "Verify you recognize your team's incident reporting escalation path.",
        "contact": "Local Security Operations Desk",
    }
    safety_check = {"passed": True, "markers": [], "paths_found": False, "urls_found": False}
    poster_id = new_ulid()
    now_iso = utc_now_iso()
    session.execute(
        text(
            """
            INSERT INTO awareness_posters (
              id, incident_id, campaign_id, template_id, audience, status,
              generated_by, content_json, safety_check_json, revision, created_at, updated_at
            )
            VALUES (
              :id, :iid, NULL, :tid, :aud, 'draft',
              'agent', :cj, :scj, 1, :now, :now
            )
            """
        ),
        {
            "id": poster_id,
            "iid": ctx.incident_id,
            "tid": args.template_id,
            "aud": args.audience,
            "cj": canonical_json(content),
            "scj": canonical_json(safety_check),
            "now": now_iso,
        },
    )
    ctx.contract.poster_draft_id = poster_id
    ctx.memory.poster_id = poster_id
    if ctx.sse_hub is not None:
        ctx.sse_hub.publish(
            "poster.updated", {"poster_id": poster_id, "status": "draft", "revision": 1}
        )
    return ToolEnvelope(
        ok=True,
        data={"poster_id": poster_id, "status": "draft", "safety_check": safety_check},
    )


def handle_t17_execute_approved_action(
    ctx: AgentToolContext,
    _session: Session,
    args: T17ExecuteApprovedActionInput,
) -> ToolEnvelope:
    """T17 execute_approved_action (X3): execute strictly within authorized M6 resume flow."""
    if ctx.job_type != "resume_after_approval":
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_POLICY_DENIED",
                message=(
                    "Direct execution is forbidden; human approval execution "
                    "requires resume_after_approval."
                ),
            ),
        )
    if ctx.authorized_approval_id != args.approval_id:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_POLICY_DENIED",
                message=(
                    f"Approval '{args.approval_id}' does not match the authorized resume approval."
                ),
            ),
        )
    if ctx.quarantine_root is None:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_PRECONDITION",
                message="Quarantine root not configured in execution context.",
            ),
        )

    from backend.app.approvals.service import execute_approved_action
    from backend.app.backup.restore import RestoreAuthorizationError, RestoreIntegrityError
    from backend.app.sandbox.paths import SandboxBoundaryError

    try:
        outcome = execute_approved_action(
            ctx.session_factory,
            ctx.backup_store,
            approval_id=args.approval_id,
            quarantine_root=ctx.quarantine_root,
            actor=ctx.actor,
            sse_hub=ctx.sse_hub,
        )
    except (RestoreAuthorizationError, SandboxBoundaryError) as exc:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_POLICY_DENIED", message=str(exc)[:300]),
        )
    except RestoreIntegrityError as exc:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_PRECONDITION", message=str(exc)[:300]),
        )

    ok_exec = outcome.get("status") in ("verified", "published")
    if not ok_exec:
        return ToolEnvelope(
            ok=False,
            data=outcome,
            error=ToolErrorDetail(
                code="E_INTERNAL",
                message=str(
                    outcome.get("error")
                    or f"Restoration ended with status '{outcome.get('status')}'."
                ),
            ),
        )
    return ToolEnvelope(ok=True, data=outcome)


def handle_t18_verify_restoration(
    ctx: AgentToolContext,
    session: Session,
    args: T18VerifyRestorationInput,
) -> ToolEnvelope:
    """T18 verify_restoration (R0): inspect persisted restoration verification hashes."""
    job = session.execute(
        text(
            "SELECT status, rto_s, data_loss_window_s FROM restoration_jobs "
            "WHERE id = :rid AND incident_id = :iid"
        ),
        {"rid": args.restoration_id, "iid": ctx.incident_id},
    ).first()
    if job is None:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_NOT_FOUND", message="Restoration job not found."),
        )
    rows = session.execute(
        text(
            "SELECT file_id, expected_sha256, actual_sha256, status "
            "FROM restoration_files WHERE restoration_id = :rid"
        ),
        {"rid": args.restoration_id},
    ).fetchall()
    per_file = [
        {
            "file_id": str(r[0]),
            "expected_sha256": str(r[1]),
            "actual_sha256": str(r[2]) if r[2] else None,
            "ok": str(r[3]) == "verified",
        }
        for r in rows
    ]
    return ToolEnvelope(
        ok=True,
        data={
            "restoration_id": args.restoration_id,
            "per_file": per_file,
            "rto_s": job[1],
            "data_loss_window_s": job[2],
            "all_ok": bool(per_file) and all(f["ok"] for f in per_file),
        },
    )


def handle_t19_finalize_incident(
    ctx: AgentToolContext,
    session: Session,
    args: T19FinalizeIncidentInput,
) -> ToolEnvelope:
    """T19 finalize_incident (W1): enforce contract sufficiency and persist factual report."""
    ev_status = ctx.contract.evaluate()
    if not ev_status["can_finalize"]:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code="E_PRECONDITION",
                message=f"Completion contract incomplete; missing: {ev_status['missing']}",
            ),
        )

    status_map = {
        "resolved": "resolved",
        "benign": "closed_benign",
        "needs_human": "needs_human",
        "awaiting_approval": "awaiting_approval",
    }
    target = status_map[args.close_reason]
    # Preserve awaiting_approval when a recovery proposal is already pending
    if ctx.contract.recovery_proposal_id and target in ("resolved", "awaiting_approval"):
        target = "awaiting_approval"
    elif (
        ctx.job_type == "investigate"
        and target == "resolved"
        and ctx.contract.classification != "benign_bulk_change"
    ):
        # M5 investigation never executes recovery; unresolved non-benign cases escalate to human.
        target = "needs_human"

    cur_row = session.execute(
        text("SELECT status FROM incidents WHERE id = :iid"), {"iid": ctx.incident_id}
    ).first()
    cur_st = str(cur_row[0]) if cur_row else "investigating"
    if cur_st != target:
        transition_incident_status(session, incident_id=ctx.incident_id, target_status=target)

    clean_notes = sanitize_untrusted_text(args.notes, max_len=1000).text
    ctx.memory.summary = clean_notes
    ctx.contract.finalized = True

    rep_id, _ = persist_incident_report(
        session, incident_id=ctx.incident_id, generated_by="agent", status="draft"
    )
    append_audit_entry(
        session,
        actor="agent",
        actor_type="agent",
        action="investigation.agent_finalized",
        target_type="incident",
        target_id=ctx.incident_id,
        details={
            "investigation_id": ctx.investigation_id,
            "final_status": target,
            "report_id": rep_id,
        },
    )
    return ToolEnvelope(ok=True, data={"report_id": rep_id, "final_status": target})


def handle_t20_escalate_to_human(
    ctx: AgentToolContext,
    session: Session,
    args: T20EscalateToHumanInput,
) -> ToolEnvelope:
    """T20 escalate_to_human (W1): record escalation rationale and route incident to needs_human."""
    clean_note = sanitize_untrusted_text(args.note, max_len=300).text
    esc_id = new_ulid()
    ev_id = store_evidence_item(
        session,
        incident_id=ctx.incident_id,
        kind="note",
        source="agent",
        tainted=False,
        content={
            "escalation_id": esc_id,
            "reason": args.reason,
            "note": clean_note,
            "provenance": {"origin_table": "incidents", "epistemic_status": "inferred"},
        },
    )
    transition_incident_status(session, incident_id=ctx.incident_id, target_status="needs_human")
    ctx.contract.escalated_to_human = True
    ctx.contract.no_proposal_reason = f"escalated:{args.reason}"
    ctx.contract.finalized = True
    ctx.memory.summary = f"Escalated to human ({args.reason}): {clean_note}"

    rep_id, _ = persist_incident_report(
        session, incident_id=ctx.incident_id, generated_by="agent", status="draft"
    )
    append_audit_entry(
        session,
        actor="agent",
        actor_type="agent",
        action="investigation.escalated_to_human",
        target_type="incident",
        target_id=ctx.incident_id,
        details={"escalation_id": esc_id, "reason": args.reason, "report_id": rep_id},
    )
    return ToolEnvelope(
        ok=True,
        data={"escalation_id": esc_id, "report_id": rep_id, "status": "needs_human"},
        evidence_ids=[ev_id],
    )

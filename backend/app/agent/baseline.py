from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.backup.restore import build_canonical_restore_plan
from backend.app.backup.scoring import (
    SnapshotAssessmentResult,
    assess_snapshot,
    compute_recommendation_confidence,
)
from backend.app.backup.store import BackupStore
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso, parse_utc_iso, utc_now_iso
from backend.app.detect.severity import apply_severity_floor
from backend.app.incidents.evidence import (
    AffectedFilesResult,
    collect_and_persist_incident_evidence,
    store_evidence_item,
)
from backend.app.incidents.manager import transition_incident_status
from backend.app.reports.facts import persist_incident_report


@dataclass(frozen=True, slots=True)
class BaselineInvestigationResult:
    """Structured outcome from the deterministic M4 baseline investigator."""

    investigation_id: str
    incident_id: str
    classification: str
    final_severity: str
    confidence: str
    incident_status: str
    affected_direct_count: int
    affected_potential_count: int
    recommended_snapshot_id: str | None
    recommendation_id: str | None
    approval_id: str | None
    report_id: str
    uncertainties: tuple[str, ...]
    missing_information: tuple[str, ...]
    evidence_ids: tuple[str, ...]


def _classify_deterministic(
    *,
    detections: list[tuple[str, str, str]],  # (id, rule_id, severity)
    rule_severity: str,
    context_signals: dict[str, Any],
    affected: AffectedFilesResult,
) -> tuple[str, str, str, list[str]]:
    """Classify incident and assign severity + confidence strictly from deterministic rules."""
    rule_ids = {r[1] for r in detections}
    missing_info: list[str] = []

    if affected.telemetry_gaps_present:
        missing_info.append("Endpoint heartbeat gap or missing telemetry window detected.")
    for af in affected.items:
        if af.telemetry_incomplete:
            missing_str = ", ".join(af.missing_fields)
            missing_info.append(
                f"Incomplete telemetry for '{af.rel_path_untrusted}': missing {missing_str}."
            )
    if context_signals.get("injection_markers_detected"):
        missing_info.append(
            "Prompt-injection markers detected in telemetry (tainted=True); raw text ignored."
        )
    if not context_signals.get("user_tool_lineage_hint"):
        missing_info.append("No concurrent process telemetry available in the detection window.")

    if "R5" in rule_ids:
        category = "recovery_inhibition"
        conf = "high" if (rule_ids & {"R1", "R2", "R3"}) else "medium"
    elif "R7" in rule_ids and not (rule_ids & {"R1", "R2", "R3", "R4", "R5", "R8"}):
        category = "telemetry_gap"
        conf = "medium"
        missing_info.append(
            "Collector stopped reporting heartbeats; events after silence are unknown."
        )
    elif "R6" in rule_ids and not (rule_ids & {"R1", "R2", "R3", "R4", "R5", "R8"}):
        category = "backup_fault"
        conf = "high"
    elif (
        context_signals.get("low_entropy_same_ext_only")
        and not context_signals.get("canary_touched")
        and not (rule_ids & {"R2", "R3", "R4", "R5", "R8"})
        and affected.items
    ):
        category = "benign_bulk_change"
        conf = "medium"
    elif rule_ids & {"R1", "R2", "R3", "R4", "R8"}:
        category = "ransomware_like"
        if len(rule_ids & {"R1", "R2", "R3", "R4", "R5", "R8"}) >= 2:
            conf = "high"
        else:
            conf = "medium"
    else:
        category = "undetermined"
        conf = "low"
        missing_info.append("Insufficient rule correlation to determine malicious vs benign cause.")

    final_sev = apply_severity_floor(rule_severity, rule_severity)
    return category, final_sev, conf, missing_info


def _gather_post_incident_hashes(
    session: Session, incident_id: str, scope_id: str | None
) -> set[str]:
    """Collect hashes written during or after incident first_suspicious_at for Lineage checks."""
    inc_row = session.execute(
        text("SELECT first_suspicious_at, detected_at FROM incidents WHERE id = :id"),
        {"id": incident_id},
    ).first()
    if inc_row is None or not scope_id:
        return set()
    first_ts = str(inc_row[0] or inc_row[1])
    since_iso = format_utc_iso(parse_utc_iso(first_ts) - timedelta(seconds=5))
    rows = session.execute(
        text(
            """
            SELECT fc.new_sha256
            FROM file_changes fc
            JOIN file_baselines fb ON fb.id = fc.file_id
            WHERE fb.scope_id = :sid AND fc.ts >= :since AND fc.new_sha256 IS NOT NULL
            """
        ),
        {"sid": scope_id, "since": since_iso},
    ).fetchall()
    return {str(r[0]) for r in rows}


def _select_baseline_snapshot(
    assessments: list[SnapshotAssessmentResult],
    *,
    target_file_ids: list[str],
) -> tuple[SnapshotAssessmentResult | None, list[dict[str, Any]], list[str]]:
    """Blueprint Section 8.12: newest snapshot passing T with zero suspect affected files."""
    if not assessments or not target_file_ids:
        return None, [], ["No candidate snapshots or baseline file IDs available."]

    target_set = set(target_file_ids)
    candidates_info: list[dict[str, Any]] = []
    chosen: SnapshotAssessmentResult | None = None

    for res in assessments:
        by_fid = {p.file_id: p for p in res.per_file}
        missing_files = [fid for fid in target_set if fid not in by_fid]
        matched = [by_fid[fid] for fid in target_file_ids if fid in by_fid]
        any_t_fail = any(p.signals["T"].state != "pass" for p in matched)
        any_suspect = any(p.verdict == "suspect" for p in matched)
        avg_score = round(sum(p.score for p in matched) / len(matched), 4) if matched else 0.0

        eligible = bool(matched) and not missing_files and not any_t_fail and not any_suspect
        candidates_info.append(
            {
                "snapshot_id": res.snapshot_id,
                "integrity_status": res.integrity_status,
                "eligible": eligible,
                "avg_score": avg_score,
                "missing_file_count": len(missing_files),
                "summary": res.summary,
            }
        )
        if eligible and chosen is None:
            chosen = res

    notes: list[str] = []
    if chosen is None:
        notes.append(
            "No single snapshot passed temporal cutoff (T) with zero suspect verdicts "
            "across all directly affected files."
        )
    return chosen, candidates_info, notes


def run_baseline_investigation(
    session_factory: sessionmaker[Session],
    store: BackupStore,  # kept in signature for symmetry & optional verification checks
    *,
    incident_id: str,
    job_id: str | None = None,
    sse_hub: SSEHub | None = None,
) -> BaselineInvestigationResult:
    """Execute the deterministic baseline workflow (no LLM calls; Blueprint Section 8.12 / M4)."""
    _ = store  # deterministic baseline reads verified DB metadata & scoring results
    started_at = utc_now_iso()
    inv_id = new_ulid()
    steps_used = 0
    sse_queue: list[tuple[str, dict[str, Any]]] = []

    with session_factory() as session:
        with session.begin():
            if job_id is None:
                job_id = new_ulid()
                session.execute(
                    text(
                        """
                        INSERT INTO agent_jobs (
                          id, incident_id, job_type, status, idempotency_key,
                          attempts, max_attempts, lease_until, run_after,
                          payload_json, last_error, created_at, updated_at
                        )
                        VALUES (
                          :jid, :iid, 'investigate', 'running', :ik,
                          1, 3, NULL, :now, '{}', NULL, :now, :now
                        )
                        """
                    ),
                    {
                        "jid": job_id,
                        "iid": incident_id,
                        "ik": f"manual:{inv_id}",
                        "now": started_at,
                    },
                )

            cur_status, cur_sev = transition_incident_status(
                session, incident_id=incident_id, target_status="investigating"
            )
            session.execute(
                text("UPDATE incidents SET analysis_mode = 'baseline' WHERE id = :iid"),
                {"iid": incident_id},
            )
            init_state = {
                "hypotheses": [
                    {
                        "id": "H1",
                        "text": "Automated ransomware-like transformation",
                        "status": "open",
                    },
                    {"id": "H2", "text": "Benign bulk formatter or user churn", "status": "open"},
                    {
                        "id": "H3",
                        "text": "Backup fault or collector telemetry gap",
                        "status": "open",
                    },
                ],
                "findings": [],
                "evidence_ids": [],
                "uncertainties": [],
                "missing_information": [],
            }
            session.execute(
                text(
                    """
                    INSERT INTO agent_investigations (
                      id, incident_id, job_id, mode, status, provider, model,
                      state_json, steps_used, tokens_in, tokens_out,
                      termination_reason, started_at, ended_at
                    )
                    VALUES (
                      :id, :iid, :jid, 'baseline', 'running', NULL, NULL,
                      :sj, 0, 0, 0, NULL, :now, NULL
                    )
                    """
                ),
                {
                    "id": inv_id,
                    "iid": incident_id,
                    "jid": job_id,
                    "sj": canonical_json(init_state),
                    "now": started_at,
                },
            )

    if sse_hub is not None:
        sse_hub.publish(
            "agent.status",
            {"investigation_id": inv_id, "status": "running", "steps_used": 0, "tokens_in": 0},
        )
        sse_hub.publish(
            "incident.updated",
            {
                "incident_id": incident_id,
                "status": "investigating",
                "severity": cur_sev,
                "analysis_mode": "baseline",
            },
        )

    # Step 1-5: Evidence collection, classification, snapshot scoring, proposal, and report facts
    with session_factory() as session:
        with session.begin():
            collected = collect_and_persist_incident_evidence(session, incident_id)
            steps_used += 1
            inc = collected["incident"]
            affected: AffectedFilesResult = collected["affected"]
            ctx: dict[str, Any] = collected["context_signals"]
            snapshots: list[dict[str, Any]] = collected["snapshots"]
            evidence_ids: list[str] = list(collected["evidence_ids"])

            det_rows = session.execute(
                text("SELECT id, rule_id, severity FROM detections WHERE incident_id = :iid"),
                {"iid": incident_id},
            ).fetchall()
            detections_meta = [(str(r[0]), str(r[1]), str(r[2])) for r in det_rows]

            category, final_sev, conf, missing_info = _classify_deterministic(
                detections=detections_meta,
                rule_severity=inc["rule_severity"],
                context_signals=ctx,
                affected=affected,
            )
            steps_used += 1

            # Update hypothesis statuses deterministically
            h_list = [
                {
                    "id": "H1",
                    "text": "Automated ransomware-like or recovery-inhibition activity",
                    "status": "supported"
                    if category in ("ransomware_like", "recovery_inhibition")
                    else "refuted",
                },
                {
                    "id": "H2",
                    "text": "Benign bulk formatter or user churn",
                    "status": "supported" if category == "benign_bulk_change" else "refuted",
                },
                {
                    "id": "H3",
                    "text": "Backup fault or collector telemetry gap",
                    "status": "supported"
                    if category in ("telemetry_gap", "backup_fault")
                    else "refuted",
                },
            ]

            uncertainties: list[str] = []
            recommended_snap_id: str | None = None
            rec_id: str | None = None
            appr_id: str | None = None
            final_inc_status = "needs_human"

            # Directly affected baseline files ONLY (never untouched snapshot files!)
            direct_files = [f for f in affected.items if f.classification == "directly_affected"]
            direct_baseline_ids = [f.file_id for f in direct_files if f.file_id is not None]
            unbaselined_direct = [f for f in direct_files if f.file_id is None]
            if unbaselined_direct:
                missing_info.append(
                    f"{len(unbaselined_direct)} directly affected path(s) lack a baseline "
                    "file_id and cannot be auto-mapped to snapshots."
                )

            assessed_results: list[SnapshotAssessmentResult] = []
            alternates_info: list[dict[str, Any]] = []

            if category in ("ransomware_like", "recovery_inhibition") and direct_baseline_ids:
                post_hashes = _gather_post_incident_hashes(session, incident_id, inc["scope_id"])
                for snap_meta in snapshots[:10]:
                    res = assess_snapshot(
                        session,
                        snapshot_id=snap_meta["snapshot_id"],
                        file_ids=direct_baseline_ids,
                        first_suspicious_at=inc["first_suspicious_at"],
                        post_incident_hashes=post_hashes,
                    )
                    assessed_results.append(res)
                steps_used += 1

                if assessed_results:
                    ev_assess = store_evidence_item(
                        session,
                        incident_id=incident_id,
                        kind="snapshot_assessment",
                        source="tool",
                        tainted=False,
                        content={
                            "assessed_snapshots": [
                                {
                                    "snapshot_id": ar.snapshot_id,
                                    "integrity_status": ar.integrity_status,
                                    "summary": ar.summary,
                                }
                                for ar in assessed_results
                            ],
                            "target_file_ids": direct_baseline_ids,
                            "provenance": {
                                "origin_table": "backup_snapshots/backup_manifest_files",
                                "epistemic_status": "observed",
                            },
                        },
                    )
                    evidence_ids.append(ev_assess)

                chosen_res, alternates_info, sel_notes = _select_baseline_snapshot(
                    assessed_results, target_file_ids=direct_baseline_ids
                )
                missing_info.extend(sel_notes)

                if chosen_res is not None:
                    recommended_snap_id = chosen_res.snapshot_id
                    chosen_pairs = [(p, chosen_res.integrity_status) for p in chosen_res.per_file]
                    rec_conf = compute_recommendation_confidence(chosen_pairs)
                    uncertainties.extend(chosen_res.uncertainties)
                    if chosen_res.integrity_status == "unverified":
                        missing_info.append(
                            f"Recommended snapshot '{recommended_snap_id}' integrity_status is "
                            "'unverified' (verification recommended before approval)."
                        )

                    # Build canonical DB restoration plan ONLY for direct_baseline_ids
                    man_rows = session.execute(
                        text(
                            """
                            SELECT file_id, rel_path, sha256, object_rel_path
                            FROM backup_manifest_files
                            WHERE snapshot_id = :sid
                              AND file_id IN (SELECT value FROM json_each(:fids))
                            """
                        ),
                        {"sid": recommended_snap_id, "fids": json.dumps(direct_baseline_ids)},
                    ).fetchall()
                    ep_row = session.execute(
                        text("SELECT sandbox_root FROM endpoints WHERE id = :ep"),
                        {"ep": inc["endpoint_id"]},
                    ).first()
                    sandbox_root = str(ep_row[0]) if ep_row else ""

                    plan_items = [
                        {
                            "file_id": str(r[0]),
                            "snapshot_id": recommended_snap_id,
                            "target_rel_path": str(r[1]),
                            "expected_sha256": str(r[2]),
                            "object_rel_path": str(r[3]),
                        }
                        for r in man_rows
                    ]
                    plan, plan_hash = build_canonical_restore_plan(
                        incident_id=incident_id,
                        sandbox_root=sandbox_root,
                        items=plan_items,
                    )
                    canonical_plan_json = canonical_json(plan)
                    rec_plan_json = canonical_json({**plan, "alternates": alternates_info})

                    snap_comp_str = next(
                        (
                            s["completed_at"]
                            for s in snapshots
                            if s["snapshot_id"] == recommended_snap_id
                        ),
                        None,
                    )
                    rpo_est = (
                        max(
                            0,
                            int(
                                (
                                    parse_utc_iso(inc["first_suspicious_at"])
                                    - parse_utc_iso(snap_comp_str)
                                ).total_seconds()
                            ),
                        )
                        if snap_comp_str
                        else None
                    )

                    # Supersede prior proposed recommendations & invalidate pending approvals
                    session.execute(
                        text(
                            """
                            UPDATE recovery_recommendations
                            SET status = 'superseded'
                            WHERE incident_id = :iid AND status = 'proposed'
                            """
                        ),
                        {"iid": incident_id},
                    )
                    session.execute(
                        text(
                            """
                            UPDATE approval_requests
                            SET status = 'invalidated'
                            WHERE incident_id = :iid AND kind = 'restore' AND status = 'pending'
                            """
                        ),
                        {"iid": incident_id},
                    )
                    rec_id = new_ulid()
                    rationale = (
                        f"Deterministic baseline selected single snapshot '{recommended_snap_id}' "
                        f"covering all {len(direct_baseline_ids)} directly affected file(s) "
                        f"without per-file mixing; integrity='{chosen_res.integrity_status}'."
                    )
                    now_rec = utc_now_iso()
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
                            "iid": incident_id,
                            "inv_id": inv_id,
                            "conf": rec_conf,
                            "rat": rationale,
                            "unc": canonical_json(
                                list(dict.fromkeys(uncertainties + missing_info))
                            ),
                            "pj": rec_plan_json,
                            "ph": plan_hash,
                            "rpo": rpo_est,
                            "now": now_rec,
                        },
                    )
                    for p in chosen_res.per_file:
                        sigs_out = {
                            k: {"state": v.state, "weight": v.weight, "reason": v.reason}
                            for k, v in p.signals.items()
                        }
                        session.execute(
                            text(
                                """
                                INSERT INTO recommendation_items (
                                  id, recommendation_id, file_id, snapshot_id,
                                  verdict, score, signals_json, accepted_unverified
                                )
                                VALUES (:id, :rid, :fid, :sid, :v, :sc, :sj, 0)
                                """
                            ),
                            {
                                "id": new_ulid(),
                                "rid": rec_id,
                                "fid": p.file_id,
                                "sid": recommended_snap_id,
                                "v": p.verdict,
                                "sc": p.score,
                                "sj": canonical_json(sigs_out),
                            },
                        )

                    # Advance incident -> recommending -> awaiting_approval
                    appr_id = new_ulid()
                    expires_at = format_utc_iso(datetime.now(UTC) + timedelta(minutes=30))
                    session.execute(
                        text(
                            """
                            INSERT INTO approval_requests (
                              id, kind, incident_id, subject_id, plan_json, plan_hash,
                              status, requested_by, restore_mode, expires_at, created_at
                            )
                            VALUES (
                              :id, 'restore', :iid, :subj, :pj, :ph,
                              'pending', 'baseline', 'in_place', :exp, :now
                            )
                            """
                        ),
                        {
                            "id": appr_id,
                            "iid": incident_id,
                            "subj": rec_id,
                            "pj": canonical_plan_json,
                            "ph": plan_hash,
                            "exp": expires_at,
                            "now": now_rec,
                        },
                    )
                    transition_incident_status(
                        session, incident_id=incident_id, target_status="recommending"
                    )
                    transition_incident_status(
                        session, incident_id=incident_id, target_status="awaiting_approval"
                    )
                    final_inc_status = "awaiting_approval"
                    sse_queue.append(
                        (
                            "recommendation.ready",
                            {
                                "incident_id": incident_id,
                                "recommendation_id": rec_id,
                                "confidence": rec_conf,
                            },
                        )
                    )
                    sse_queue.append(
                        (
                            "approval.requested",
                            {"approval_id": appr_id, "kind": "restore", "status": "pending"},
                        )
                    )
                else:
                    uncertainties.extend(chosen_res.uncertainties if chosen_res else ())
                    transition_incident_status(
                        session, incident_id=incident_id, target_status="needs_human"
                    )
                    final_inc_status = "needs_human"
            elif category == "benign_bulk_change":
                transition_incident_status(
                    session, incident_id=incident_id, target_status="closed_benign"
                )
                final_inc_status = "closed_benign"
            else:
                if (
                    category in ("ransomware_like", "recovery_inhibition")
                    and not direct_baseline_ids
                ):
                    missing_info.append(
                        "No directly affected baseline files found for automated restore planning."
                    )
                transition_incident_status(
                    session, incident_id=incident_id, target_status="needs_human"
                )
                final_inc_status = "needs_human"

            # Record structured finding evidence & update incident assessment
            finding_content = {
                "classification": category,
                "final_severity": final_sev,
                "confidence": conf,
                "hypotheses": h_list,
                "affected_summary": {
                    "directly_affected": affected.directly_affected_count,
                    "potentially_affected": affected.potentially_affected_count,
                },
                "recommended_snapshot_id": recommended_snap_id,
                "recommendation_id": rec_id,
                "missing_information": missing_info,
                "uncertainties": list(dict.fromkeys(uncertainties)),
                "provenance": {
                    "origin_table": "incidents/detections/incident_evidence",
                    "epistemic_status": "inferred",
                    "uncertainty": (
                        "Deterministic baseline classification does not infer intent or "
                        "reconcile partial clean snapshots."
                    ),
                },
            }
            ev_finding = store_evidence_item(
                session,
                incident_id=incident_id,
                kind="finding",
                source="detector",
                tainted=bool(ctx.get("injection_markers_detected")),
                content=finding_content,
            )
            evidence_ids.append(ev_finding)

            assessment_doc = {
                "classification": category,
                "severity": final_sev,
                "confidence": conf,
                "evidence_ids": evidence_ids,
                "missing_information": missing_info,
                "uncertainties": list(dict.fromkeys(uncertainties)),
                "alternates": alternates_info,
            }
            session.execute(
                text(
                    """
                    UPDATE incidents
                    SET category = :cat,
                        final_severity = :fsev,
                        confidence = :conf,
                        analysis_mode = 'baseline',
                        assessment_json = :aj
                    WHERE id = :iid
                    """
                ),
                {
                    "cat": category,
                    "fsev": final_sev,
                    "conf": conf,
                    "aj": canonical_json(assessment_doc),
                    "iid": incident_id,
                },
            )

            report_id, _ = persist_incident_report(
                session, incident_id=incident_id, generated_by="baseline", status="draft"
            )
            steps_used += 1

            ended_at = utc_now_iso()
            final_state = {
                "hypotheses": h_list,
                "findings": [finding_content],
                "evidence_ids": evidence_ids,
                "affected_file_ids": direct_baseline_ids,
                "snapshot_ids_assessed": [a.snapshot_id for a in assessed_results],
                "recommendation_id": rec_id,
                "approval_id": appr_id,
                "report_id": report_id,
                "missing_information": missing_info,
                "uncertainties": list(dict.fromkeys(uncertainties)),
                "contract": {
                    "evidence_collected": True,
                    "benign_hypothesis_tested": True,
                    "affected_files_identified": True,
                    "snapshots_assessed": bool(assessed_results)
                    or category not in ("ransomware_like", "recovery_inhibition"),
                    "recommendation_or_escalation": True,
                    "report_facts_generated": True,
                },
            }
            session.execute(
                text(
                    """
                    UPDATE agent_investigations
                    SET status = 'completed',
                        state_json = :sj,
                        steps_used = :steps,
                        termination_reason = :term,
                        ended_at = :now
                    WHERE id = :id
                    """
                ),
                {
                    "sj": canonical_json(final_state),
                    "steps": steps_used,
                    "term": f"baseline_completed:{final_inc_status}",
                    "now": ended_at,
                    "id": inv_id,
                },
            )
            append_audit_entry(
                session,
                actor="baseline",
                actor_type="system",
                action="investigation.baseline_completed",
                target_type="incident",
                target_id=incident_id,
                details={
                    "investigation_id": inv_id,
                    "classification": category,
                    "final_severity": final_sev,
                    "status": final_inc_status,
                    "recommendation_id": rec_id,
                    "approval_id": appr_id,
                },
            )

    if sse_hub is not None:
        for ev_name, ev_data in sse_queue:
            sse_hub.publish(ev_name, ev_data)
        sse_hub.publish(
            "agent.status",
            {
                "investigation_id": inv_id,
                "status": "completed",
                "steps_used": steps_used,
                "tokens_in": 0,
            },
        )
        sse_hub.publish(
            "incident.updated",
            {
                "incident_id": incident_id,
                "status": final_inc_status,
                "severity": final_sev,
                "analysis_mode": "baseline",
            },
        )

    return BaselineInvestigationResult(
        investigation_id=inv_id,
        incident_id=incident_id,
        classification=category,
        final_severity=final_sev,
        confidence=conf,
        incident_status=final_inc_status,
        affected_direct_count=affected.directly_affected_count,
        affected_potential_count=affected.potentially_affected_count,
        recommended_snapshot_id=recommended_snap_id,
        recommendation_id=rec_id,
        approval_id=appr_id,
        report_id=report_id,
        uncertainties=tuple(dict.fromkeys(uncertainties)),
        missing_information=tuple(missing_info),
        evidence_ids=tuple(evidence_ids),
    )

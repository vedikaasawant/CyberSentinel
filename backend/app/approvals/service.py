from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.baseline import run_baseline_investigation
from backend.app.agent.queue import enqueue_investigation_job
from backend.app.backup.restore import (
    RestorationResult,
    RestoreAuthorizationError,
    execute_authorized_restore,
)
from backend.app.backup.scoring import assess_snapshot
from backend.app.backup.store import BackupStore
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_sha256, sha256_bytes
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.core.sse import SSEHub
from backend.app.core.time import parse_utc_iso, utc_now_iso
from backend.app.db.session import db_transaction
from backend.app.incidents.evidence import store_evidence_item
from backend.app.incidents.manager import transition_incident_status
from backend.app.reports.facts import persist_incident_report
from backend.app.sandbox.paths import ALLOWED_RESTORE_EXTENSIONS, SandboxBoundaryError
from backend.app.sandbox.reparse import is_reparse_or_symlink
from backend.app.sandbox.sandbox_fs import SandboxFS


class ApprovalNotFoundError(Exception):
    """Raised when an approval request or restoration job ID does not exist."""


class ApprovalConflictError(Exception):
    """Raised when an approval request is expired, consumed, rejected, or non-pending."""


class ApprovalPlanMismatchError(Exception):
    """Raised when submitted or live plan hashes disagree with stored approval state."""


def expire_stale_approvals(
    session: Session,
    *,
    now: datetime | None = None,
    sse_hub: SSEHub | None = None,
) -> list[str]:
    """Expire stale pending/approved requests and reconcile stuck incidents."""
    now_dt = now or datetime.now(UTC)
    rows = session.execute(
        text(
            """
            SELECT id, kind, subject_id, incident_id, expires_at
            FROM approval_requests
            WHERE status IN ('pending', 'approved')
            """
        )
    ).fetchall()

    expired_ids: list[str] = []
    touched_restore_incidents: set[str] = set()
    for aid, kind, subject_id, inc_id, exp_s in rows:
        if parse_utc_iso(str(exp_s)) <= now_dt:
            aid_s = str(aid)
            session.execute(
                text("UPDATE approval_requests SET status = 'expired' WHERE id = :aid"),
                {"aid": aid_s},
            )
            if str(kind) == "restore":
                session.execute(
                    text(
                        "UPDATE recovery_recommendations SET status = 'expired' "
                        "WHERE id = :rid AND status IN ('proposed', 'approved')"
                    ),
                    {"rid": str(subject_id)},
                )
                touched_restore_incidents.add(str(inc_id))
            append_audit_entry(
                session,
                actor="system",
                actor_type="system",
                action="approval.expired",
                target_type="approval_request",
                target_id=aid_s,
                details={"incident_id": str(inc_id), "kind": str(kind)},
            )
            expired_ids.append(aid_s)
            if sse_hub is not None:
                sse_hub.publish(
                    "approval.decided",
                    {"approval_id": aid_s, "kind": str(kind), "status": "expired"},
                )

    # Reconcile any incident still stuck in recommending/awaiting_approval with no live restore
    # approval and no active job (handles both newly expired rows and pre-existing stale DB state).
    stale_inc_rows = session.execute(
        text(
            """
            SELECT i.id, COALESCE(i.final_severity, i.rule_severity), i.analysis_mode
            FROM incidents i
            WHERE i.status IN ('awaiting_approval', 'recommending')
              AND NOT EXISTS (
                SELECT 1 FROM approval_requests ar
                WHERE ar.incident_id = i.id AND ar.kind = 'restore'
                  AND ar.status IN ('pending', 'approved', 'consumed')
              )
              AND NOT EXISTS (
                SELECT 1 FROM agent_jobs aj
                WHERE aj.incident_id = i.id
                  AND aj.status IN ('queued', 'leased', 'running')
              )
              AND EXISTS (
                SELECT 1 FROM approval_requests ar
                WHERE ar.incident_id = i.id AND ar.kind = 'restore'
                  AND ar.status IN ('expired', 'rejected', 'invalidated')
              )
            """
        )
    ).fetchall()
    for inc_id_row, inc_sev, inc_mode in stale_inc_rows:
        inc_id_s = str(inc_id_row)
        transition_incident_status(session, incident_id=inc_id_s, target_status="needs_human")
        if sse_hub is not None:
            sse_hub.publish(
                "incident.updated",
                {
                    "incident_id": inc_id_s,
                    "status": "needs_human",
                    "severity": str(inc_sev),
                    "analysis_mode": str(inc_mode),
                },
            )
    return expired_ids


def list_approvals(
    session: Session,
    *,
    status: str | None = None,
    kind: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """List approval requests with summary incident & item metadata ordered newest first."""
    clauses = ["1=1"]
    params: dict[str, Any] = {"lim": limit}
    if status:
        clauses.append("ar.status = :st")
        params["st"] = status
    if kind:
        clauses.append("ar.kind = :kd")
        params["kd"] = kind

    where_sql = " AND ".join(clauses)
    rows = session.execute(
        text(
            f"""
            SELECT ar.id, ar.kind, ar.incident_id, ar.subject_id, ar.status,
                   ar.restore_mode, ar.plan_hash, ar.expires_at, ar.decided_by,
                   ar.decided_at, ar.decision_reason, ar.consumed_at, ar.created_at,
                   i.title, COALESCE(i.final_severity, i.rule_severity) AS severity,
                   ar.plan_json
            FROM approval_requests ar
            JOIN incidents i ON i.id = ar.incident_id
            WHERE {where_sql}
            ORDER BY ar.created_at DESC, ar.id DESC
            LIMIT :lim
            """
        ),
        params,
    ).fetchall()

    items: list[dict[str, Any]] = []
    for r in rows:
        plan_obj = json.loads(str(r[15]))
        snap_ids = list(
            dict.fromkeys(
                str(it["snapshot_id"])
                for it in plan_obj.get("items", [])
                if isinstance(it, dict) and it.get("snapshot_id")
            )
        )
        items.append(
            {
                "id": str(r[0]),
                "kind": str(r[1]),
                "incident_id": str(r[2]),
                "subject_id": str(r[3]),
                "status": str(r[4]),
                "restore_mode": str(r[5]) if r[5] else None,
                "plan_hash": str(r[6]),
                "expires_at": str(r[7]),
                "decided_by": str(r[8]) if r[8] else None,
                "decided_at": str(r[9]) if r[9] else None,
                "decision_reason": str(r[10]) if r[10] else None,
                "consumed_at": str(r[11]) if r[11] else None,
                "created_at": str(r[12]),
                "incident_title": str(r[13]),
                "incident_severity": str(r[14]),
                "file_count": len(plan_obj.get("items", [])),
                "snapshot_ids": snap_ids,
            }
        )
    return items


def get_approval_detail(session: Session, approval_id: str) -> dict[str, Any]:
    """Render an approval request cleanly from DB rows, separating untrusted prose."""
    row = session.execute(
        text(
            """
            SELECT ar.id, ar.kind, ar.incident_id, ar.subject_id, ar.plan_json,
                   ar.plan_hash, ar.status, ar.requested_by, ar.restore_mode,
                   ar.decided_by, ar.decided_at, ar.decision_reason,
                   ar.expires_at, ar.consumed_at, ar.created_at,
                   i.title, i.category, i.status, COALESCE(i.final_severity, i.rule_severity)
            FROM approval_requests ar
            JOIN incidents i ON i.id = ar.incident_id
            WHERE ar.id = :aid
            """
        ),
        {"aid": approval_id},
    ).first()
    if row is None:
        raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")

    plan_obj = json.loads(str(row[4]))
    recomputed_hash = canonical_sha256(plan_obj)
    stored_hash = str(row[5])

    rec_meta: dict[str, Any] | None = None
    verdict_items: list[dict[str, Any]] = []
    if str(row[1]) == "restore":
        rec = session.execute(
            text(
                """
                SELECT id, status, overall_confidence, rationale_untrusted,
                       uncertainties_json, plan_hash, rpo_estimate_s, created_at
                FROM recovery_recommendations
                WHERE id = :rid
                """
            ),
            {"rid": str(row[3])},
        ).first()
        if rec is not None:
            rec_meta = {
                "id": str(rec[0]),
                "status": str(rec[1]),
                "overall_confidence": str(rec[2]),
                "rationale_untrusted": sanitize_untrusted_text(str(rec[3] or ""), max_len=800).text,
                "uncertainties": json.loads(str(rec[4])),
                "plan_hash": str(rec[5]),
                "rpo_estimate_s": int(rec[6]) if rec[6] is not None else None,
                "created_at": str(rec[7]),
            }
            ri_rows = session.execute(
                text(
                    """
                    SELECT ri.file_id, ri.snapshot_id, ri.verdict, ri.score,
                           ri.signals_json, ri.accepted_unverified,
                           fb.rel_path, bs.completed_at, bs.integrity_status
                    FROM recommendation_items ri
                    JOIN file_baselines fb ON fb.id = ri.file_id
                    JOIN backup_snapshots bs ON bs.id = ri.snapshot_id
                    WHERE ri.recommendation_id = :rid
                    ORDER BY fb.rel_path ASC
                    """
                ),
                {"rid": str(rec[0])},
            ).fetchall()
            for r in ri_rows:
                verdict_items.append(
                    {
                        "file_id": str(r[0]),
                        "snapshot_id": str(r[1]),
                        "verdict": str(r[2]),
                        "score": float(r[3]),
                        "signals": json.loads(str(r[4])),
                        "accepted_unverified": bool(r[5]),
                        "rel_path_untrusted": sanitize_untrusted_text(str(r[6])).text,
                        "snapshot_completed_at": str(r[7]) if r[7] else None,
                        "snapshot_integrity_status": str(r[8]),
                    }
                )

    job_row = session.execute(
        text(
            "SELECT id, status, preserved_rel_dir, rto_s, data_loss_window_s, "
            "started_at, finished_at, error FROM restoration_jobs WHERE approval_id = :aid"
        ),
        {"aid": approval_id},
    ).first()

    return {
        "approval": {
            "id": str(row[0]),
            "kind": str(row[1]),
            "incident_id": str(row[2]),
            "subject_id": str(row[3]),
            "status": str(row[6]),
            "requested_by": str(row[7]),
            "restore_mode": str(row[8]) if row[8] else None,
            "plan_hash": stored_hash,
            "plan_hash_valid": recomputed_hash == stored_hash,
            "decided_by": str(row[9]) if row[9] else None,
            "decided_at": str(row[10]) if row[10] else None,
            "decision_reason": str(row[11]) if row[11] else None,
            "expires_at": str(row[12]),
            "consumed_at": str(row[13]) if row[13] else None,
            "created_at": str(row[14]),
        },
        "incident": {
            "id": str(row[2]),
            "title": str(row[15]),
            "category": str(row[16]),
            "status": str(row[17]),
            "severity": str(row[18]),
        },
        "plan": plan_obj,
        "recommendation": rec_meta,
        "verdict_items": verdict_items,
        "restoration": (
            {
                "id": str(job_row[0]),
                "status": str(job_row[1]),
                "preserved_rel_dir": str(job_row[2]) if job_row[2] else None,
                "rto_s": float(job_row[3]) if job_row[3] is not None else None,
                "data_loss_window_s": float(job_row[4]) if job_row[4] is not None else None,
                "started_at": str(job_row[5]) if job_row[5] else None,
                "finished_at": str(job_row[6]) if job_row[6] else None,
                "error": str(job_row[7]) if job_row[7] else None,
            }
            if job_row is not None
            else None
        ),
    }


def _recompute_live_restore_plan_hash(
    session: Session,
    *,
    incident_id: str,
    rec_id: str,
    stored_plan: dict[str, Any],
) -> tuple[bool, str | None, str]:
    """Recompute canonical plan hash from live DB baseline/manifest/endpoint rows."""
    inc_ep = session.execute(
        text(
            """
            SELECT i.endpoint_id, e.sandbox_root
            FROM incidents i
            JOIN endpoints e ON e.id = i.endpoint_id
            WHERE i.id = :iid
            """
        ),
        {"iid": incident_id},
    ).first()
    if inc_ep is None:
        return False, "Incident or endpoint missing.", ""
    ep_id, sandbox_root = str(inc_ep[0]), str(inc_ep[1])

    live_items: list[dict[str, Any]] = []
    for item in stored_plan.get("items", []):
        fid = str(item.get("file_id", ""))
        sid = str(item.get("snapshot_id", ""))
        row = session.execute(
            text(
                """
                SELECT bmf.rel_path, bmf.sha256, bmf.object_rel_path, bs.status
                FROM backup_manifest_files bmf
                JOIN backup_snapshots bs ON bs.id = bmf.snapshot_id
                JOIN protected_scopes ps ON ps.id = bs.scope_id
                JOIN file_baselines fb ON fb.id = bmf.file_id AND fb.scope_id = ps.id
                WHERE bmf.snapshot_id = :sid AND bmf.file_id = :fid AND ps.endpoint_id = :ep
                """
            ),
            {"sid": sid, "fid": fid, "ep": ep_id},
        ).first()
        if row is None or str(row[3]) != "complete":
            return False, f"Live manifest/ownership invalid for '{fid}' in '{sid}'.", ""
        live_items.append(
            {
                "file_id": fid,
                "snapshot_id": sid,
                "expected_sha256": str(row[1]),
                "target_rel_path": str(row[0]),
                "object_rel_path": str(row[2]),
                "preserve_original": True,
            }
        )

    normalized_live = {
        "incident_id": incident_id,
        "sandbox_root": sandbox_root,
        "items": sorted(live_items, key=lambda x: (str(x["target_rel_path"]), str(x["file_id"]))),
    }
    return True, None, canonical_sha256(normalized_live)


def decide_approval(
    session_factory: sessionmaker[Session],
    *,
    approval_id: str,
    decision: Literal["approve", "reject"],
    plan_hash: str,
    restore_mode: Literal["in_place", "side_by_side"] | None = None,
    reason: str = "",
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
    now: datetime | None = None,
    max_reproposals: int = 2,
) -> dict[str, Any]:
    """Record human decision on a pending approval and enqueue resume_after_approval."""
    now_dt = now or datetime.now(UTC)
    now_iso = utc_now_iso()
    clean_reason = sanitize_untrusted_text(reason, max_len=500).text

    with db_transaction(session_factory) as session:
        expire_stale_approvals(session, now=now_dt, sse_hub=sse_hub)
        row = session.execute(
            text(
                """
                SELECT id, kind, incident_id, subject_id, plan_json, plan_hash, status
                FROM approval_requests
                WHERE id = :aid
                """
            ),
            {"aid": approval_id},
        ).first()
        if row is None:
            raise ApprovalNotFoundError(f"Approval '{approval_id}' not found.")

        kind = str(row[1])
        inc_id = str(row[2])
        subj_id = str(row[3])
        plan_obj = json.loads(str(row[4]))
        stored_hash = str(row[5])
        cur_status = str(row[6])

        if cur_status != "pending":
            raise ApprovalConflictError(
                f"Approval '{approval_id}' is '{cur_status}' and cannot be decided."
            )

        recomputed_from_json = canonical_sha256(plan_obj)
        if plan_hash != stored_hash or recomputed_from_json != stored_hash:
            session.execute(
                text("UPDATE approval_requests SET status = 'invalidated' WHERE id = :aid"),
                {"aid": approval_id},
            )
            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="approval.plan_hash_mismatch",
                target_type="approval_request",
                target_id=approval_id,
                details={"incident_id": inc_id, "submitted_hash": plan_hash},
            )
            raise ApprovalPlanMismatchError(
                "Plan hash mismatch against stored canonical approval plan."
            )

        if kind == "restore":
            ok_live, live_err, live_hash = _recompute_live_restore_plan_hash(
                session, incident_id=inc_id, rec_id=subj_id, stored_plan=plan_obj
            )
            if not ok_live or live_hash != stored_hash:
                session.execute(
                    text("UPDATE approval_requests SET status = 'invalidated' WHERE id = :aid"),
                    {"aid": approval_id},
                )
                append_audit_entry(
                    session,
                    actor=actor,
                    actor_type="human",
                    action="approval.live_plan_mismatch",
                    target_type="approval_request",
                    target_id=approval_id,
                    details={"incident_id": inc_id, "error": live_err or "live_hash_mismatch"},
                )
                raise ApprovalPlanMismatchError(
                    live_err or "Recomputed live plan hash disagrees with stored approval plan."
                )

        if decision == "approve":
            chosen_mode = restore_mode or "in_place" if kind == "restore" else None
            upd = session.execute(
                text(
                    """
                    UPDATE approval_requests
                    SET status = 'approved',
                        restore_mode = :rm,
                        decided_by = :actor,
                        decided_at = :now,
                        decision_reason = :reas
                    WHERE id = :aid AND status = 'pending'
                    """
                ),
                {
                    "aid": approval_id,
                    "rm": chosen_mode,
                    "actor": actor,
                    "now": now_iso,
                    "reas": clean_reason,
                },
            )
            if upd.rowcount != 1:
                raise ApprovalConflictError("Approval was concurrently modified.")
            if kind == "restore":
                session.execute(
                    text("UPDATE recovery_recommendations SET status = 'approved' WHERE id = :rid"),
                    {"rid": subj_id},
                )
            enq = enqueue_investigation_job(
                session,
                incident_id=inc_id,
                job_type="resume_after_approval",
                idempotency_key=f"resume:{approval_id}:approve",
                payload={"approval_id": approval_id, "decision": "approve", "kind": kind},
            )
            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="approval.approved",
                target_type="approval_request",
                target_id=approval_id,
                details={
                    "incident_id": inc_id,
                    "kind": kind,
                    "restore_mode": chosen_mode,
                    "plan_hash": stored_hash,
                    "job_id": enq.job_id,
                },
            )
            final_status = "approved"
        else:
            upd = session.execute(
                text(
                    """
                    UPDATE approval_requests
                    SET status = 'rejected',
                        decided_by = :actor,
                        decided_at = :now,
                        decision_reason = :reas
                    WHERE id = :aid AND status = 'pending'
                    """
                ),
                {
                    "aid": approval_id,
                    "actor": actor,
                    "now": now_iso,
                    "reas": clean_reason,
                },
            )
            if upd.rowcount != 1:
                raise ApprovalConflictError("Approval was concurrently modified.")
            if kind == "restore":
                session.execute(
                    text("UPDATE recovery_recommendations SET status = 'rejected' WHERE id = :rid"),
                    {"rid": subj_id},
                )
            rej_cnt = int(
                session.execute(
                    text(
                        "SELECT COUNT(*) FROM approval_requests "
                        "WHERE incident_id = :iid AND kind = :kd AND status = 'rejected'"
                    ),
                    {"iid": inc_id, "kd": kind},
                ).scalar()
                or 0
            )
            job_id: str | None = None
            inc_row = session.execute(
                text("SELECT status FROM incidents WHERE id = :iid"), {"iid": inc_id}
            ).first()
            inc_st = str(inc_row[0]) if inc_row else ""
            if kind == "restore" and inc_st == "awaiting_approval":
                if rej_cnt > max_reproposals:
                    transition_incident_status(
                        session, incident_id=inc_id, target_status="needs_human"
                    )
                else:
                    transition_incident_status(
                        session, incident_id=inc_id, target_status="recommending"
                    )
                    enq = enqueue_investigation_job(
                        session,
                        incident_id=inc_id,
                        job_type="resume_after_approval",
                        idempotency_key=f"resume:{approval_id}:reject",
                        payload={
                            "approval_id": approval_id,
                            "decision": "reject",
                            "kind": kind,
                            "reason_untrusted": clean_reason,
                        },
                    )
                    job_id = enq.job_id
            else:
                enq = None

            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="approval.rejected",
                target_type="approval_request",
                target_id=approval_id,
                details={
                    "incident_id": inc_id,
                    "kind": kind,
                    "rejected_count": rej_cnt,
                    "max_reproposals": max_reproposals,
                    "reason": clean_reason,
                },
            )
            final_status = "rejected"
            enq_id = job_id

        result_payload = {
            "approval_id": approval_id,
            "incident_id": inc_id,
            "kind": kind,
            "status": final_status,
            "decision": decision,
            "restore_mode": restore_mode if decision == "approve" else None,
            "plan_hash": stored_hash,
            "decided_by": actor,
            "decided_at": now_iso,
            "reason": clean_reason,
            "resume_job_id": enq.job_id if decision == "approve" else enq_id,
        }

    if sse_hub is not None:
        sse_hub.publish(
            "approval.decided",
            {"approval_id": approval_id, "kind": kind, "status": final_status},
        )
    return result_payload


def _invalidate_approval(
    session_factory: sessionmaker[Session],
    *,
    approval_id: str,
    incident_id: str,
    actor: str,
    reason: str,
) -> None:
    """Mark a compromised or invalid approval 'invalidated' cleanly and record audit."""
    with db_transaction(session_factory) as session:
        session.execute(
            text(
                "UPDATE approval_requests SET status = 'invalidated' "
                "WHERE id = :aid AND status IN ('pending', 'approved')"
            ),
            {"aid": approval_id},
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="system",
            action="approval.invalidated",
            target_type="approval_request",
            target_id=approval_id,
            details={"incident_id": incident_id, "reason": reason[:300]},
        )


def validate_approval_for_execution(
    session_factory: sessionmaker[Session],
    store: BackupStore,
    *,
    approval_id: str,
    actor: str = "local_operator",
    now: datetime | None = None,
) -> tuple[str, str, str]:
    """Perform all pre-execution authorization, ownership, scorer, and sandbox checks."""
    now_dt = now or datetime.now(UTC)
    with db_transaction(session_factory) as session:
        expire_stale_approvals(session, now=now_dt)
        appr = session.execute(
            text(
                """
                SELECT kind, incident_id, subject_id, plan_json, plan_hash, status
                FROM approval_requests
                WHERE id = :aid
                """
            ),
            {"aid": approval_id},
        ).first()
        if appr is None:
            raise RestoreAuthorizationError(f"Approval '{approval_id}' does not exist.")

        kind, inc_id, subj_id, plan_json_s, stored_hash, status = (
            str(appr[0]),
            str(appr[1]),
            str(appr[2]),
            str(appr[3]),
            str(appr[4]),
            str(appr[5]),
        )
        if status != "approved":
            raise RestoreAuthorizationError(
                f"Approval '{approval_id}' is '{status}', not 'approved'."
            )

        existing_job = session.execute(
            text("SELECT id FROM restoration_jobs WHERE approval_id = :aid LIMIT 1"),
            {"aid": approval_id},
        ).first()
        if existing_job is not None:
            raise RestoreAuthorizationError("Duplicate execution denied: restoration job exists.")

        plan = json.loads(plan_json_s)
        if canonical_sha256(plan) != stored_hash:
            _invalidate_approval(
                session_factory,
                approval_id=approval_id,
                incident_id=inc_id,
                actor=actor,
                reason="plan_hash_mismatch",
            )
            raise RestoreAuthorizationError("Plan hash mismatch against canonical plan.")

        if kind == "publish_poster":
            return kind, inc_id, ""

        rec = session.execute(
            text(
                "SELECT plan_hash, status FROM recovery_recommendations "
                "WHERE id = :rid AND incident_id = :iid"
            ),
            {"rid": subj_id, "iid": inc_id},
        ).first()
        if rec is None or str(rec[0]) != stored_hash or str(rec[1]) not in ("approved", "proposed"):
            raise RestoreAuthorizationError("Recommendation missing, superseded, or tampered.")

        ok_live, live_err, live_hash = _recompute_live_restore_plan_hash(
            session, incident_id=inc_id, rec_id=subj_id, stored_plan=plan
        )
        if not ok_live or live_hash != stored_hash:
            raise RestoreAuthorizationError(live_err or "Live DB plan ownership/hash check failed.")

        inc_row = session.execute(
            text(
                """
                SELECT COALESCE(i.first_suspicious_at, i.detected_at), e.sandbox_root
                FROM incidents i
                JOIN endpoints e ON e.id = i.endpoint_id
                WHERE i.id = :iid
                """
            ),
            {"iid": inc_id},
        ).first()
        first_susp = str(inc_row[0]) if inc_row else utc_now_iso()
        sandbox_root = str(inc_row[1]) if inc_row else str(plan.get("sandbox_root", ""))
        scope_id_row = session.execute(
            text("SELECT scope_id FROM incidents WHERE id = :iid"), {"iid": inc_id}
        ).first()
        scope_id = str(scope_id_row[0] or "") if scope_id_row else ""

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

        accepted_unv = {
            str(r[0])
            for r in session.execute(
                text(
                    "SELECT file_id FROM recommendation_items "
                    "WHERE recommendation_id = :rid AND accepted_unverified = 1"
                ),
                {"rid": subj_id},
            ).fetchall()
        }

        fs = SandboxFS(sandbox_root)
        by_snap: dict[str, list[str]] = {}
        for item in plan.get("items", []):
            fid = str(item["file_id"])
            sid = str(item["snapshot_id"])
            tpath = str(item["target_rel_path"])
            ext = Path(tpath).suffix.lower()
            if ext not in ALLOWED_RESTORE_EXTENSIONS:
                raise SandboxBoundaryError(f"Forbidden restore extension '{ext}' on '{tpath}'.")
            resolved = fs.resolve_path(tpath, must_exist=False)
            if is_reparse_or_symlink(resolved):
                raise SandboxBoundaryError(f"Target path '{tpath}' is a symlink/reparse point.")
            blob = store.read_object(str(item["object_rel_path"]))
            if sha256_bytes(blob) != str(item["expected_sha256"]):
                raise RestoreAuthorizationError(f"Backup object corruption for '{fid}'.")
            by_snap.setdefault(sid, []).append(fid)

        for sid, fids in by_snap.items():
            assess = assess_snapshot(
                session,
                snapshot_id=sid,
                file_ids=fids,
                first_suspicious_at=first_susp,
                post_incident_hashes=post_hashes,
            )
            for pf in assess.per_file:
                if pf.verdict == "suspect":
                    raise RestoreAuthorizationError(
                        f"Refused restore: file '{pf.file_id}' in '{sid}' scored 'suspect'."
                    )
                if pf.verdict == "unverified" and pf.file_id not in accepted_unv:
                    raise RestoreAuthorizationError(
                        f"Refused restore: unverified file '{pf.file_id}' lacks acceptance."
                    )

        return kind, inc_id, first_susp


def execute_approved_action(
    session_factory: sessionmaker[Session],
    store: BackupStore,
    *,
    approval_id: str,
    quarantine_root: Path,
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
    simulate_fail_after_files: int | None = None,
) -> dict[str, Any]:
    """Execute an approved restore or poster publication after full pre-checks."""
    try:
        kind, inc_id, first_susp = validate_approval_for_execution(
            session_factory, store, approval_id=approval_id, actor=actor
        )
    except (SandboxBoundaryError, RestoreAuthorizationError) as exc:
        # Invalidate tampered/unsafe approved requests cleanly (without touching sandbox)
        with session_factory() as chk_s:
            row = chk_s.execute(
                text("SELECT status, incident_id FROM approval_requests WHERE id = :aid"),
                {"aid": approval_id},
            ).first()
            if row is not None and str(row[0]) == "approved":
                _invalidate_approval(
                    session_factory,
                    approval_id=approval_id,
                    incident_id=str(row[1]),
                    actor=actor,
                    reason=str(exc),
                )
        raise

    if kind == "publish_poster":
        now_iso = utc_now_iso()
        with db_transaction(session_factory) as session:
            appr = session.execute(
                text("SELECT subject_id, status FROM approval_requests WHERE id = :aid"),
                {"aid": approval_id},
            ).first()
            if appr is None or str(appr[1]) != "approved":
                raise RestoreAuthorizationError("Approval is not approved.")
            poster_id = str(appr[0])
            session.execute(
                text(
                    "UPDATE approval_requests SET status = 'consumed', consumed_at = :now "
                    "WHERE id = :aid AND status = 'approved'"
                ),
                {"aid": approval_id, "now": now_iso},
            )
            session.execute(
                text(
                    "UPDATE awareness_posters "
                    "SET status = 'published', published_at = :now, updated_at = :now "
                    "WHERE id = :pid"
                ),
                {"pid": poster_id, "now": now_iso},
            )
            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="poster.published",
                target_type="awareness_poster",
                target_id=poster_id,
                details={"approval_id": approval_id, "incident_id": inc_id},
            )
        if sse_hub is not None:
            sse_hub.publish(
                "poster.updated",
                {"poster_id": poster_id, "status": "published", "revision": 1},
            )
        return {"kind": "publish_poster", "poster_id": poster_id, "status": "published"}

    # Transition awaiting_approval -> executing if needed before restore
    with db_transaction(session_factory) as session:
        cur_st = str(
            session.execute(
                text("SELECT status FROM incidents WHERE id = :iid"), {"iid": inc_id}
            ).scalar()
            or ""
        )
        if cur_st == "awaiting_approval":
            transition_incident_status(session, incident_id=inc_id, target_status="executing")
            if sse_hub is not None:
                sse_hub.publish(
                    "incident.updated",
                    {"incident_id": inc_id, "status": "executing", "analysis_mode": "agent"},
                )

    res: RestorationResult = execute_authorized_restore(
        session_factory,
        store,
        approval_id=approval_id,
        quarantine_root=quarantine_root,
        first_suspicious_at=first_susp,
        actor=actor,
        sse_hub=sse_hub,
        simulate_fail_after_files=simulate_fail_after_files,
    )

    verified_cnt = sum(1 for f in res.files if f.status == "verified")
    failed_cnt = sum(1 for f in res.files if f.status == "failed")
    skipped_cnt = sum(1 for f in res.files if f.status == "skipped")

    with db_transaction(session_factory) as session:
        inc_meta = session.execute(
            text("SELECT status, analysis_mode FROM incidents WHERE id = :iid"), {"iid": inc_id}
        ).first()
        cur_st = str(inc_meta[0]) if inc_meta else ""
        cur_mode = (
            str(inc_meta[1])
            if inc_meta and inc_meta[1] in ("agent", "baseline", "mixed")
            else "baseline"
        )
        if cur_st == "executing":
            transition_incident_status(session, incident_id=inc_id, target_status="verifying")

        target_final = "resolved" if res.status == "verified" else "needs_human"
        transition_incident_status(session, incident_id=inc_id, target_status=target_final)
        if target_final == "resolved":
            session.execute(
                text("UPDATE incidents SET resolved_at = :now WHERE id = :iid"),
                {"now": utc_now_iso(), "iid": inc_id},
            )

        summary_text = (
            f"Recovery execution {res.status}: {verified_cnt} verified, {failed_cnt} failed, "
            f"{skipped_cnt} skipped. Originals preserved at '{res.preserved_dir}'. "
            "Limitation: SHA-256 verification confirms snapshot byte identity only, "
            "not that the backed-up version was malware-free."
        )
        store_evidence_item(
            session,
            incident_id=inc_id,
            kind="note",
            source="tool",
            tainted=False,
            content={
                "restoration_id": res.restoration_id,
                "status": res.status,
                "verified_count": verified_cnt,
                "failed_count": failed_cnt,
                "skipped_count": skipped_cnt,
                "preserved_dir": res.preserved_dir,
                "rto_s": res.rto_s,
                "data_loss_window_s": res.data_loss_window_s,
                "summary": summary_text,
                "provenance": {
                    "origin_table": "restoration_jobs",
                    "origin_ids": [res.restoration_id],
                    "epistemic_status": "observed",
                },
            },
        )
        rep_id, _ = persist_incident_report(
            session, incident_id=inc_id, generated_by=cur_mode, status="final"
        )
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human",
            action=f"incident.{target_final}",
            target_type="incident",
            target_id=inc_id,
            details={
                "restoration_id": res.restoration_id,
                "restoration_status": res.status,
                "report_id": rep_id,
            },
        )

    if sse_hub is not None:
        sse_hub.publish(
            "incident.updated",
            {"incident_id": inc_id, "status": target_final, "analysis_mode": cur_mode},
        )

    return {
        "kind": "restore",
        "restoration_id": res.restoration_id,
        "approval_id": approval_id,
        "incident_id": inc_id,
        "incident_status": target_final,
        "status": res.status,
        "verified_count": verified_cnt,
        "failed_count": failed_cnt,
        "skipped_count": skipped_cnt,
        "preserved_dir": res.preserved_dir,
        "rto_s": res.rto_s,
        "data_loss_window_s": res.data_loss_window_s,
        "summary": summary_text,
        "error": res.error,
    }


def get_restoration_detail(session: Session, restoration_id: str) -> dict[str, Any]:
    """Return restoration job progress, verified file hashes, RTO, and data-loss window."""
    job = session.execute(
        text(
            """
            SELECT id, approval_id, incident_id, status, preserved_rel_dir,
                   approval_granted_at, started_at, finished_at,
                   rto_s, data_loss_window_s, error
            FROM restoration_jobs
            WHERE id = :rid
            """
        ),
        {"rid": restoration_id},
    ).first()
    if job is None:
        raise ApprovalNotFoundError(f"Restoration job '{restoration_id}' not found.")

    files = session.execute(
        text(
            """
            SELECT file_id, snapshot_id, target_rel_path, preserved_rel_path,
                   expected_sha256, actual_sha256, status, error
            FROM restoration_files
            WHERE restoration_id = :rid
            ORDER BY target_rel_path ASC
            """
        ),
        {"rid": restoration_id},
    ).fetchall()

    return {
        "id": str(job[0]),
        "approval_id": str(job[1]),
        "incident_id": str(job[2]),
        "status": str(job[3]),
        "preserved_rel_dir": str(job[4]) if job[4] else None,
        "approval_granted_at": str(job[5]),
        "started_at": str(job[6]) if job[6] else None,
        "finished_at": str(job[7]) if job[7] else None,
        "rto_s": float(job[8]) if job[8] is not None else None,
        "data_loss_window_s": float(job[9]) if job[9] is not None else None,
        "error": str(job[10]) if job[10] else None,
        "files": [
            {
                "file_id": str(f[0]),
                "snapshot_id": str(f[1]),
                "target_rel_path": str(f[2]),
                "preserved_rel_path": str(f[3]) if f[3] else None,
                "expected_sha256": str(f[4]),
                "actual_sha256": str(f[5]) if f[5] else None,
                "status": str(f[6]),
                "error": str(f[7]) if f[7] else None,
            }
            for f in files
        ],
    }


def handle_rejected_proposal_resume(
    session_factory: sessionmaker[Session],
    store: BackupStore,
    *,
    incident_id: str,
    approval_id: str,
    reason_untrusted: str,
    sse_hub: SSEHub | None = None,
) -> None:
    """Record operator rejection feedback and trigger deterministic re-evaluation if open."""
    with db_transaction(session_factory) as session:
        inc = session.execute(
            text("SELECT status FROM incidents WHERE id = :iid"), {"iid": incident_id}
        ).first()
        if inc is None or str(inc[0]) != "recommending":
            return
        store_evidence_item(
            session,
            incident_id=incident_id,
            kind="note",
            source="human",
            tainted=False,
            content={
                "approval_id": approval_id,
                "decision": "rejected",
                "reason_untrusted": sanitize_untrusted_text(reason_untrusted, max_len=500).text,
                "provenance": {
                    "origin_table": "approval_requests",
                    "origin_ids": [approval_id],
                    "epistemic_status": "observed",
                },
            },
        )

    # Re-evaluate deterministically cleanly (avoids infinite reject/propose LLM loops)
    run_baseline_investigation(session_factory, store, incident_id=incident_id, sse_hub=sse_hub)

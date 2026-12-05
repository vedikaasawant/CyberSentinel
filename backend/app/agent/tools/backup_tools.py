from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.agent.policy import (
    verify_scope_belongs_to_incident,
    verify_snapshot_belongs_to_incident,
)
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.schemas import (
    T09ListSnapshotsInput,
    T10VerifyBackupIntegrityInput,
    T11AssessSnapshotInput,
    T12CompareSnapshotInput,
    ToolEnvelope,
    ToolErrorDetail,
)
from backend.app.backup.scoring import assess_snapshot
from backend.app.backup.verify import (
    VerifyLimitExceededError,
    VerifyNotFoundError,
    VerifyStateError,
    verify_snapshot,
)
from backend.app.core.hashing import sha256_bytes
from backend.app.core.sanitize import sanitize_untrusted_text
from backend.app.incidents.evidence import list_scope_snapshots_for_incident


def _post_incident_hashes(session: Session, incident_id: str) -> tuple[str, set[str]]:
    row = session.execute(
        text(
            "SELECT scope_id, COALESCE(first_suspicious_at, detected_at) "
            "FROM incidents WHERE id = :iid"
        ),
        {"iid": incident_id},
    ).first()
    if row is None:
        return "", set()
    scope_id = str(row[0] or "")
    first_susp = str(row[1])
    hashes = {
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
    return first_susp, hashes


def handle_t09_list_snapshots(
    ctx: AgentToolContext,
    session: Session,
    args: T09ListSnapshotsInput,
) -> ToolEnvelope:
    """T09 list_snapshots (R0): list complete scope snapshots with overlap metadata."""
    chk = verify_scope_belongs_to_incident(
        session, incident_id=ctx.incident_id, scope_id=args.scope_id
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(code="E_POLICY_DENIED", message=chk.reason or "Scope mismatch."),
        )

    snaps = list_scope_snapshots_for_incident(session, ctx.incident_id, limit=args.limit)
    if args.before:
        snaps = [s for s in snaps if s["completed_at"] <= args.before]
    ctx.contract.available_snapshots_count = len(snaps)

    ev_rows = session.execute(
        text(
            "SELECT id FROM incident_evidence WHERE incident_id = :iid AND kind = 'backup_state' "
            "ORDER BY created_at DESC LIMIT 2"
        ),
        {"iid": ctx.incident_id},
    ).fetchall()
    return ToolEnvelope(
        ok=True,
        data={"snapshots": snaps[: args.limit]},
        evidence_ids=[str(r[0]) for r in ev_rows],
        truncated=len(snaps) > args.limit,
    )


def handle_t10_verify_backup_integrity(
    ctx: AgentToolContext,
    session: Session,
    args: T10VerifyBackupIntegrityInput,
) -> ToolEnvelope:
    """T10 verify_backup_integrity (R0/verify): run deterministic verification & record evidence."""
    chk = verify_snapshot_belongs_to_incident(
        session, incident_id=ctx.incident_id, snapshot_id=args.snapshot_id, require_complete=True
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code=chk.error_code or "E_POLICY_DENIED",  # type: ignore[arg-type]
                message=chk.reason or "Snapshot denied.",
            ),
        )

    # T10 writes verification metadata to snapshot_verifications inside a RW transaction
    try:
        from backend.app.db.session import db_transaction

        with db_transaction(ctx.session_factory) as rw_sess:
            res = verify_snapshot(
                rw_sess,
                ctx.backup_store,
                snapshot_id=args.snapshot_id,
                depth=args.depth,
                actor="agent_tool",
                sse_hub=ctx.sse_hub,
            )
    except VerifyLimitExceededError as exc:
        return ToolEnvelope(
            ok=False, error=ToolErrorDetail(code="E_POLICY_DENIED", message=str(exc))
        )
    except (VerifyNotFoundError, VerifyStateError) as exc:
        return ToolEnvelope(ok=False, error=ToolErrorDetail(code="E_NOT_FOUND", message=str(exc)))

    from backend.app.db.session import db_transaction
    from backend.app.incidents.evidence import store_evidence_item

    with db_transaction(ctx.session_factory) as rw_sess:
        ev_id = store_evidence_item(
            rw_sess,
            incident_id=ctx.incident_id,
            kind="verification",
            source="tool",
            tainted=False,
            content={
                "verification_id": res.verification_id,
                "snapshot_id": res.snapshot_id,
                "depth": res.depth,
                "result": res.result,
                "integrity_status": res.integrity_status,
                "checked_objects": res.checked_objects,
                "failed_objects": list(res.failed_objects),
                "duration_ms": res.duration_ms,
                "notes": list(res.notes),
                "provenance": {
                    "origin_table": "snapshot_verifications",
                    "origin_ids": [res.verification_id],
                    "epistemic_status": "observed",
                },
            },
        )
    return ToolEnvelope(
        ok=True,
        data={
            "verification_id": res.verification_id,
            "snapshot_id": res.snapshot_id,
            "depth": res.depth,
            "result": res.result,
            "integrity_status": res.integrity_status,
            "checked_objects": res.checked_objects,
            "failed_objects": list(res.failed_objects)[:20],
            "duration_ms": res.duration_ms,
            "notes": list(res.notes),
        },
        evidence_ids=[ev_id],
        truncated=len(res.failed_objects) > 20,
    )


def handle_t11_assess_snapshot(
    ctx: AgentToolContext,
    session: Session,
    args: T11AssessSnapshotInput,
) -> ToolEnvelope:
    """T11 assess_snapshot (R0): run deterministic 7-signal scorer and persist evidence."""
    chk = verify_snapshot_belongs_to_incident(
        session, incident_id=ctx.incident_id, snapshot_id=args.snapshot_id, require_complete=True
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code=chk.error_code or "E_POLICY_DENIED",  # type: ignore[arg-type]
                message=chk.reason or "Snapshot denied.",
            ),
        )

    first_susp, post_hashes = _post_incident_hashes(session, ctx.incident_id)
    res = assess_snapshot(
        session,
        snapshot_id=args.snapshot_id,
        file_ids=args.file_ids,
        first_suspicious_at=first_susp,
        post_incident_hashes=post_hashes,
    )
    ctx.contract.assessed_snapshot_ids.add(args.snapshot_id)

    per_file_out = [
        {
            "file_id": p.file_id,
            "rel_path_untrusted": sanitize_untrusted_text(p.rel_path).text,
            "verdict": p.verdict,
            "score": p.score,
            "signals": {k: v.state for k, v in p.signals.items()},
            "reasons": list(p.reasons),
        }
        for p in res.per_file
    ]

    from backend.app.db.session import db_transaction
    from backend.app.incidents.evidence import store_evidence_item

    with db_transaction(ctx.session_factory) as rw_sess:
        ev_id = store_evidence_item(
            rw_sess,
            incident_id=ctx.incident_id,
            kind="snapshot_assessment",
            source="tool",
            tainted=False,
            content={
                "snapshot_id": res.snapshot_id,
                "integrity_status": res.integrity_status,
                "summary": res.summary,
                "target_file_ids": list(args.file_ids),
                "per_file": per_file_out,
                "uncertainties": list(res.uncertainties),
                "provenance": {
                    "origin_table": "backup_snapshots/backup_manifest_files",
                    "epistemic_status": "observed",
                },
            },
        )
    return ToolEnvelope(
        ok=True,
        data={
            "snapshot_id": res.snapshot_id,
            "integrity_status": res.integrity_status,
            "summary": res.summary,
            "per_file": per_file_out,
            "uncertainties": list(res.uncertainties),
        },
        evidence_ids=[ev_id],
    )


def handle_t12_compare_snapshot(
    ctx: AgentToolContext,
    session: Session,
    args: T12CompareSnapshotInput,
) -> ToolEnvelope:
    """T12 compare_snapshot_to_current (R0): compare manifest hashes vs current SandboxFS files."""
    chk = verify_snapshot_belongs_to_incident(
        session, incident_id=ctx.incident_id, snapshot_id=args.snapshot_id, require_complete=True
    )
    if not chk.allowed:
        return ToolEnvelope(
            ok=False,
            error=ToolErrorDetail(
                code=chk.error_code or "E_POLICY_DENIED",  # type: ignore[arg-type]
                message=chk.reason or "Snapshot denied.",
            ),
        )

    ep_row = session.execute(
        text(
            """
            SELECT e.sandbox_root
            FROM incidents i
            JOIN endpoints e ON e.id = i.endpoint_id
            WHERE i.id = :iid
            """
        ),
        {"iid": ctx.incident_id},
    ).first()
    if ep_row is None:
        return ToolEnvelope(
            ok=False, error=ToolErrorDetail(code="E_NOT_FOUND", message="Endpoint missing.")
        )

    from backend.app.sandbox.sandbox_fs import SandboxFS

    fs = SandboxFS(str(ep_row[0]))
    man_rows = session.execute(
        text(
            """
            SELECT file_id, rel_path, sha256
            FROM backup_manifest_files
            WHERE snapshot_id = :sid
            ORDER BY rel_path ASC
            """
        ),
        {"sid": args.snapshot_id},
    ).fetchall()

    diffs: list[dict[str, Any]] = []
    man_paths: set[str] = set()
    for fid, rel_p, exp_sha in man_rows:
        rel_s = str(rel_p)
        man_paths.add(rel_s)
        target = fs.resolve_path(rel_s, must_exist=False)
        if not target.is_file():
            state = "missing"
        else:
            cur_sha = sha256_bytes(fs.read_bytes(rel_s))
            state = "same" if cur_sha == str(exp_sha) else "changed"
        diffs.append(
            {
                "file_id": str(fid),
                "rel_path_untrusted": sanitize_untrusted_text(rel_s).text,
                "state": state,
            }
        )

    truncated = len(diffs) > args.limit
    return ToolEnvelope(
        ok=True,
        data={"snapshot_id": args.snapshot_id, "diffs": diffs[: args.limit]},
        truncated=truncated,
    )

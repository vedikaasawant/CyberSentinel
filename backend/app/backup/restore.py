from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from backend.app.backup.store import BackupStore
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_sha256, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import parse_utc_iso, utc_now_iso
from backend.app.sandbox.paths import ALLOWED_RESTORE_EXTENSIONS, SandboxBoundaryError
from backend.app.sandbox.reparse import is_reparse_or_symlink, verify_open_handle_path
from backend.app.sandbox.sandbox_fs import SandboxFS


class RestoreAuthorizationError(Exception):
    """Raised when an approval is missing, unapproved, expired, consumed, or tampered."""


class RestoreIntegrityError(Exception):
    """Raised when source backup objects or disk preconditions fail before restore."""


@dataclass(frozen=True, slots=True)
class RestoredFileResult:
    """Per-file restoration verification outcome."""

    file_id: str
    snapshot_id: str
    target_rel_path: str
    preserved_rel_path: str | None
    expected_sha256: str
    actual_sha256: str | None
    status: str
    error: str | None = None


@dataclass(frozen=True, slots=True)
class RestorationResult:
    """Overall restoration job result with measured RTO and data-loss window."""

    restoration_id: str
    approval_id: str
    status: str
    preserved_dir: str
    rto_s: float | None
    data_loss_window_s: float | None
    files: tuple[RestoredFileResult, ...]
    error: str | None = None


def build_canonical_restore_plan(
    *,
    incident_id: str,
    sandbox_root: str,
    items: list[dict[str, Any]],
) -> tuple[dict[str, Any], str]:
    """Construct canonical DB restoration plan dict and its SHA-256 plan_hash."""
    normalized_items = sorted(
        [
            {
                "file_id": str(it["file_id"]),
                "snapshot_id": str(it["snapshot_id"]),
                "expected_sha256": str(it["expected_sha256"]),
                "target_rel_path": str(it["target_rel_path"]),
                "object_rel_path": str(it["object_rel_path"]),
                "preserve_original": True,
            }
            for it in items
        ],
        key=lambda x: (x["target_rel_path"], x["file_id"]),
    )
    plan = {
        "incident_id": incident_id,
        "sandbox_root": sandbox_root,
        "items": normalized_items,
    }
    return plan, canonical_sha256(plan)


def execute_authorized_restore(
    session_factory: sessionmaker[Any],
    store: BackupStore,
    *,
    approval_id: str,
    quarantine_root: Path,
    first_suspicious_at: str | None = None,
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
    simulate_fail_after_files: int | None = None,
) -> RestorationResult:
    """Execute selective restoration strictly after approval validation (Section 8.8/13.7)."""
    now_dt = datetime.now(UTC)
    now_iso = utc_now_iso()
    restoration_id = new_ulid()
    preserved_rel_dir = f"quarantine/{restoration_id}"
    preserved_abs_dir = quarantine_root / restoration_id

    # 1. Validate approval and atomically consume it
    with session_factory() as session:
        with session.begin():
            appr = session.execute(
                text(
                    """
                    SELECT kind, incident_id, plan_json, plan_hash, status,
                           restore_mode, decided_at, expires_at
                    FROM approval_requests
                    WHERE id = :aid
                    """
                ),
                {"aid": approval_id},
            ).first()
            if appr is None:
                raise RestoreAuthorizationError(f"Approval '{approval_id}' does not exist.")
            kind, incident_id, plan_json, stored_hash, status, restore_mode, decided_at, exp = appr
            if kind != "restore":
                raise RestoreAuthorizationError("Approval kind is not 'restore'.")
            if status != "approved":
                raise RestoreAuthorizationError(
                    f"Approval '{approval_id}' is '{status}', not 'approved'."
                )
            if parse_utc_iso(str(exp)) <= now_dt:
                session.execute(
                    text("UPDATE approval_requests SET status = 'expired' WHERE id = :aid"),
                    {"aid": approval_id},
                )
                raise RestoreAuthorizationError(f"Approval '{approval_id}' has expired.")

            plan = json.loads(str(plan_json))
            recomputed_hash = canonical_sha256(plan)
            if recomputed_hash != stored_hash:
                raise RestoreAuthorizationError("Plan hash mismatch against canonical plan.")

            existing_job = session.execute(
                text("SELECT id FROM restoration_jobs WHERE approval_id = :aid LIMIT 1"),
                {"aid": approval_id},
            ).first()
            if existing_job is not None:
                raise RestoreAuthorizationError("Restoration job already exists for this approval.")

            upd = session.execute(
                text(
                    """
                    UPDATE approval_requests
                    SET status = 'consumed', consumed_at = :now
                    WHERE id = :aid AND status = 'approved'
                    """
                ),
                {"aid": approval_id, "now": now_iso},
            )
            if upd.rowcount != 1:
                raise RestoreAuthorizationError("Approval was concurrently consumed or changed.")

            approval_granted_at = str(decided_at or now_iso)
            session.execute(
                text(
                    """
                    INSERT INTO restoration_jobs (
                      id, approval_id, incident_id, status, preserved_rel_dir,
                      approval_granted_at, started_at
                    )
                    VALUES (:rid, :aid, :iid, 'preserving', :pdir, :aga, :now)
                    """
                ),
                {
                    "rid": restoration_id,
                    "aid": approval_id,
                    "iid": incident_id,
                    "pdir": preserved_rel_dir,
                    "aga": approval_granted_at,
                    "now": now_iso,
                },
            )

    mode = str(restore_mode or "in_place")
    items: list[dict[str, Any]] = list(plan.get("items", []))
    sandbox_root = str(plan.get("sandbox_root", ""))
    file_results: list[RestoredFileResult] = []
    job_error: str | None = None

    try:
        fs = SandboxFS(sandbox_root)

        # 2. Re-hash every source object against manifest expectations BEFORE modifying sandbox
        source_blobs: dict[str, bytes] = {}
        total_needed_bytes = 0
        snapshot_completed_times: list[datetime] = []

        with session_factory() as session:
            for item in items:
                fid = str(item["file_id"])
                sid = str(item["snapshot_id"])
                target_rel = str(item["target_rel_path"])
                expected_sha = str(item["expected_sha256"])
                obj_rel = str(item["object_rel_path"])

                # Validate destination path & extension upfront
                fs.resolve_path(target_rel, must_exist=False)
                ext = Path(target_rel).suffix.lower()
                if ext not in ALLOWED_RESTORE_EXTENSIONS:
                    raise SandboxBoundaryError(
                        f"Extension '{ext}' on '{target_rel}' is not allowlisted for restoration."
                    )

                man_row = session.execute(
                    text(
                        """
                        SELECT bmf.sha256, bs.status, bs.completed_at
                        FROM backup_manifest_files bmf
                        JOIN backup_snapshots bs ON bs.id = bmf.snapshot_id
                        WHERE bmf.snapshot_id = :sid AND bmf.file_id = :fid
                        """
                    ),
                    {"sid": sid, "fid": fid},
                ).first()
                if man_row is None or man_row[1] != "complete":
                    raise RestoreIntegrityError(
                        f"Manifest entry or complete snapshot missing for file '{fid}'."
                    )
                if str(man_row[0]) != expected_sha:
                    raise RestoreIntegrityError(
                        f"Plan expected_sha256 disagrees with manifest for '{fid}'."
                    )
                if man_row[2]:
                    snapshot_completed_times.append(parse_utc_iso(str(man_row[2])))

                blob = store.read_object(obj_rel)
                if sha256_bytes(blob) != expected_sha:
                    raise RestoreIntegrityError(
                        f"Source backup object '{obj_rel}' failed SHA-256 verification."
                    )
                source_blobs[f"{sid}:{fid}"] = blob
                total_needed_bytes += len(blob)

        # Check free disk space (2x needed + 1 MB headroom for quarantine copies + atomic replace)
        quarantine_root.mkdir(parents=True, exist_ok=True)
        free_bytes = shutil.disk_usage(quarantine_root).free
        if free_bytes < (total_needed_bytes * 2 + 1_048_576):
            raise RestoreIntegrityError("Insufficient free disk space for safe restoration.")

        # 3. Preserve existing originals to data/quarantine/<restoration_id>/ (copy, never delete)
        if is_reparse_or_symlink(quarantine_root):
            raise SandboxBoundaryError("Quarantine root cannot be a reparse point.")
        preserved_abs_dir.mkdir(parents=True, exist_ok=True)

        preserved_map: dict[str, str | None] = {}
        for item in items:
            fid = str(item["file_id"])
            target_rel = str(item["target_rel_path"])
            pres_rel: str | None = None
            target_path = fs.resolve_path(target_rel, must_exist=False)
            if target_path.is_file():
                orig_bytes = fs.read_bytes(target_rel)
                dest_pres = (preserved_abs_dir / target_rel).resolve()
                if not dest_pres.is_relative_to(preserved_abs_dir.resolve()):
                    raise SandboxBoundaryError("Quarantine destination escaped quarantine dir.")
                dest_pres.parent.mkdir(parents=True, exist_ok=True)
                with dest_pres.open("wb") as fh:
                    verify_open_handle_path(fh, dest_pres)
                    fh.write(orig_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                pres_rel = f"{preserved_rel_dir}/{target_rel}"
            preserved_map[fid] = pres_rel

        # 4. Atomic restore per file + post-write SHA-256 verification
        with session_factory() as session:
            with session.begin():
                session.execute(
                    text("UPDATE restoration_jobs SET status = 'restoring' WHERE id = :rid"),
                    {"rid": restoration_id},
                )

        files_total = len(items)
        for idx, item in enumerate(items, start=1):
            fid = str(item["file_id"])
            sid = str(item["snapshot_id"])
            target_rel = str(item["target_rel_path"])
            expected_sha = str(item["expected_sha256"])
            pres_rel = preserved_map.get(fid)
            dest_rel = (
                f"restored_{restoration_id}/{target_rel}" if mode == "side_by_side" else target_rel
            )

            try:
                if simulate_fail_after_files is not None and idx > simulate_fail_after_files:
                    raise OSError("Simulated mid-restore interruption")

                blob = source_blobs[f"{sid}:{fid}"]
                fs.write_bytes_atomic(
                    dest_rel,
                    blob,
                    allowed_extensions=ALLOWED_RESTORE_EXTENSIONS,
                )
                actual_sha = sha256_bytes(fs.read_bytes(dest_rel))
                ok = actual_sha == expected_sha
                file_results.append(
                    RestoredFileResult(
                        file_id=fid,
                        snapshot_id=sid,
                        target_rel_path=dest_rel,
                        preserved_rel_path=pres_rel,
                        expected_sha256=expected_sha,
                        actual_sha256=actual_sha,
                        status="verified" if ok else "failed",
                        error=None if ok else "Post-restore SHA-256 mismatch",
                    )
                )
                if not ok:
                    job_error = f"Hash mismatch after restoring '{dest_rel}'"
                    break
                if sse_hub is not None:
                    sse_hub.publish(
                        "restore.progress",
                        {
                            "restoration_id": restoration_id,
                            "status": "restoring",
                            "files_done": idx,
                            "files_total": files_total,
                        },
                    )
            except Exception as file_exc:
                job_error = str(file_exc)[:300]
                file_results.append(
                    RestoredFileResult(
                        file_id=fid,
                        snapshot_id=sid,
                        target_rel_path=dest_rel,
                        preserved_rel_path=pres_rel,
                        expected_sha256=expected_sha,
                        actual_sha256=None,
                        status="failed",
                        error=job_error,
                    )
                )
                # Leave remaining files untouched as 'skipped'
                for rem in items[idx:]:
                    rem_fid = str(rem["file_id"])
                    rem_rel = str(rem["target_rel_path"])
                    file_results.append(
                        RestoredFileResult(
                            file_id=rem_fid,
                            snapshot_id=str(rem["snapshot_id"]),
                            target_rel_path=rem_rel,
                            preserved_rel_path=preserved_map.get(rem_fid),
                            expected_sha256=str(rem["expected_sha256"]),
                            actual_sha256=None,
                            status="skipped",
                            error="Aborted after earlier file failure",
                        )
                    )
                break

        verified_count = sum(1 for f in file_results if f.status == "verified")
        all_ok = verified_count == len(items) and len(items) > 0 and job_error is None
        final_status = "verified" if all_ok else ("partial" if verified_count > 0 else "failed")

        finished_dt = datetime.now(UTC)
        finished_iso = utc_now_iso()
        rto_s = round(
            max(0.0, (finished_dt - parse_utc_iso(approval_granted_at)).total_seconds()), 4
        )
        data_loss_s: float | None = None
        if first_suspicious_at and snapshot_completed_times:
            susp_dt = parse_utc_iso(first_suspicious_at)
            oldest_snap_dt = min(snapshot_completed_times)
            data_loss_s = round(max(0.0, (susp_dt - oldest_snap_dt).total_seconds()), 4)

    except Exception as exc:
        job_error = str(exc)[:300]
        final_status = "failed"
        finished_iso = utc_now_iso()
        rto_s = None
        data_loss_s = None

    with session_factory() as session:
        with session.begin():
            for fr in file_results:
                session.execute(
                    text(
                        """
                        INSERT INTO restoration_files (
                          id, restoration_id, file_id, snapshot_id, target_rel_path,
                          preserved_rel_path, expected_sha256, actual_sha256, status, error
                        )
                        VALUES (
                          :id, :rid, :fid, :sid, :tpath,
                          :ppath, :esha, :asha, :st, :err
                        )
                        """
                    ),
                    {
                        "id": new_ulid(),
                        "rid": restoration_id,
                        "fid": fr.file_id,
                        "sid": fr.snapshot_id,
                        "tpath": fr.target_rel_path,
                        "ppath": fr.preserved_rel_path,
                        "esha": fr.expected_sha256,
                        "asha": fr.actual_sha256,
                        "st": fr.status,
                        "err": fr.error,
                    },
                )

            session.execute(
                text(
                    """
                    UPDATE restoration_jobs
                    SET status = :st, finished_at = :fin, rto_s = :rto,
                        data_loss_window_s = :dlw, error = :err
                    WHERE id = :rid
                    """
                ),
                {
                    "rid": restoration_id,
                    "st": final_status,
                    "fin": finished_iso,
                    "rto": rto_s,
                    "dlw": data_loss_s,
                    "err": job_error,
                },
            )
            append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action=f"restore.{final_status}",
                target_type="restoration_job",
                target_id=restoration_id,
                details={
                    "approval_id": approval_id,
                    "mode": mode,
                    "verified_files": sum(1 for f in file_results if f.status == "verified"),
                    "total_files": len(items),
                    "rto_s": rto_s,
                    "data_loss_window_s": data_loss_s,
                    "error": job_error,
                },
            )

    if sse_hub is not None:
        sse_hub.publish(
            "restore.verified",
            {
                "restoration_id": restoration_id,
                "all_ok": final_status == "verified",
                "rto_s": rto_s,
            },
        )

    return RestorationResult(
        restoration_id=restoration_id,
        approval_id=approval_id,
        status=final_status,
        preserved_dir=preserved_rel_dir,
        rto_s=rto_s,
        data_loss_window_s=data_loss_s,
        files=tuple(file_results),
        error=job_error,
    )

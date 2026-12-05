from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.backup.engine import emit_r6_backup_event
from backend.app.backup.manifest import compute_manifest_bytes_sha256
from backend.app.backup.store import BackupStore
from backend.app.backup.structure import validate_file_structure
from backend.app.core.audit import append_audit_entry
from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import utc_now_iso

FULL_VERIFY_MAX_FILES = 500
FULL_VERIFY_MAX_BYTES = 209_715_200  # 200 MB per Blueprint Section 8.5 / 12.3

CHECKSUM_DISCLAIMER = (
    "A matching checksum proves the object is unchanged since backup; "
    "it does not prove the file was clean when backed up."
)
METADATA_LIMIT_NOTE = (
    "Metadata verification checks manifest hash, chain link, object existence, and sizes; "
    "it cannot detect silent corruption of object contents."
)


class VerifyNotFoundError(Exception):
    """Raised when snapshot does not exist."""


class VerifyStateError(Exception):
    """Raised when snapshot is not in 'complete' status."""


class VerifyLimitExceededError(Exception):
    """Raised when full verification exceeds file count or byte limits."""


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Persisted snapshot verification summary."""

    verification_id: str
    snapshot_id: str
    depth: str
    result: str
    integrity_status: str
    checked_objects: int
    failed_objects: tuple[dict[str, Any], ...]
    notes: tuple[str, ...]
    duration_ms: int


def verify_snapshot(
    session: Session,
    store: BackupStore,
    *,
    snapshot_id: str,
    depth: Literal["metadata", "sampled", "full"],
    sample_fraction: float = 0.20,
    sample_seed: int | None = None,
    actor: str = "local_operator",
    sse_hub: SSEHub | None = None,
) -> VerificationResult:
    """Run metadata, sampled, or full verification on a complete snapshot."""
    started_at = utc_now_iso()
    t0_ms = _now_monotonic_ms()

    snap_row = session.execute(
        text(
            """
            SELECT bs.scope_id, bs.status, bs.file_count, bs.total_bytes,
                   bs.manifest_sha256, bs.prev_snapshot_id, bs.prev_manifest_sha256,
                   ps.endpoint_id, e.sandbox_root
            FROM backup_snapshots bs
            JOIN protected_scopes ps ON ps.id = bs.scope_id
            JOIN endpoints e ON e.id = ps.endpoint_id
            WHERE bs.id = :id
            """
        ),
        {"id": snapshot_id},
    ).first()
    if snap_row is None:
        raise VerifyNotFoundError(f"Snapshot '{snapshot_id}' not found.")

    (
        scope_id,
        snap_status,
        file_count,
        total_bytes,
        expected_manifest_sha,
        prev_snap_id,
        expected_prev_manifest_sha,
        endpoint_id,
        sandbox_root,
    ) = snap_row

    if snap_status != "complete":
        raise VerifyStateError(
            f"Snapshot '{snapshot_id}' has status '{snap_status}' and cannot be verified."
        )

    if depth == "full":
        fc = int(file_count or 0)
        tb = int(total_bytes or 0)
        if fc > FULL_VERIFY_MAX_FILES or tb > FULL_VERIFY_MAX_BYTES:
            raise VerifyLimitExceededError(
                f"Full verification limited to {FULL_VERIFY_MAX_FILES} files and "
                f"{FULL_VERIFY_MAX_BYTES} bytes."
            )

    failures: list[dict[str, Any]] = []
    notes: list[str] = [CHECKSUM_DISCLAIMER]
    if depth == "metadata":
        notes.append(METADATA_LIMIT_NOTE)

    # 1. Verify manifest integrity and hash-chain linkage
    manifest_files: list[dict[str, Any]] = []
    try:
        raw_man = store.read_manifest(snapshot_id)
        parsed_man, actual_man_sha = compute_manifest_bytes_sha256(raw_man)
        if actual_man_sha != expected_manifest_sha:
            failures.append(
                {
                    "kind": "manifest_hash_mismatch",
                    "expected": expected_manifest_sha,
                    "actual": actual_man_sha,
                }
            )
        if parsed_man.get("prev_manifest_sha256") != expected_prev_manifest_sha:
            failures.append(
                {
                    "kind": "manifest_chain_mismatch",
                    "expected": expected_prev_manifest_sha,
                    "actual": parsed_man.get("prev_manifest_sha256"),
                }
            )
        if prev_snap_id is not None:
            prev_row = session.execute(
                text("SELECT manifest_sha256 FROM backup_snapshots WHERE id = :pid"),
                {"pid": prev_snap_id},
            ).first()
            if prev_row is None or prev_row[0] != expected_prev_manifest_sha:
                failures.append({"kind": "prev_snapshot_chain_broken", "prev_id": prev_snap_id})
        raw_files = parsed_man.get("files")
        if isinstance(raw_files, list):
            manifest_files = raw_files
        else:
            failures.append({"kind": "manifest_files_invalid"})
    except (FileNotFoundError, ValueError, Exception) as exc:
        failures.append({"kind": "manifest_unreadable", "error": str(exc)})

    # Fallback to DB manifest list if manifest JSON was missing/corrupt so object failures also log
    db_files = session.execute(
        text(
            """
            SELECT file_id, rel_path, sha256, size_bytes, ftype, object_rel_path
            FROM backup_manifest_files
            WHERE snapshot_id = :sid
            ORDER BY rel_path ASC
            """
        ),
        {"sid": snapshot_id},
    ).fetchall()

    if manifest_files and len(manifest_files) != len(db_files):
        failures.append(
            {
                "kind": "manifest_db_count_mismatch",
                "manifest_count": len(manifest_files),
                "db_count": len(db_files),
            }
        )

    files_to_check = [
        {
            "file_id": str(r[0]),
            "rel_path": str(r[1]),
            "sha256": str(r[2]),
            "size_bytes": int(r[3]),
            "ftype": str(r[4]),
            "object_rel_path": str(r[5]),
        }
        for r in db_files
    ]

    # 2. Metadata check on every object (existence & size)
    checked_objects = 0
    for item in files_to_check:
        checked_objects += 1
        try:
            actual_sz = store.object_stat_size(item["object_rel_path"])
            if actual_sz != item["size_bytes"]:
                failures.append(
                    {
                        "kind": "object_size_mismatch",
                        "file_id": item["file_id"],
                        "object_rel_path": item["object_rel_path"],
                        "expected_size": item["size_bytes"],
                        "actual_size": actual_sz,
                    }
                )
        except (FileNotFoundError, Exception) as exc:
            failures.append(
                {
                    "kind": "object_missing",
                    "file_id": item["file_id"],
                    "object_rel_path": item["object_rel_path"],
                    "error": str(exc),
                }
            )

    # 3. Content re-hash & structural checks for sampled / full
    content_targets: list[dict[str, Any]] = []
    if depth == "full":
        content_targets = files_to_check
    elif depth == "sampled" and files_to_check:
        sample_count = max(1, math.ceil(len(files_to_check) * sample_fraction))
        sample_count = min(sample_count, len(files_to_check))
        rng = random.Random(sample_seed) if sample_seed is not None else random.SystemRandom()
        content_targets = rng.sample(files_to_check, sample_count)

    for item in content_targets:
        try:
            data = store.read_object(item["object_rel_path"])
            actual_sha = sha256_bytes(data)
            if actual_sha != item["sha256"]:
                failures.append(
                    {
                        "kind": "object_hash_mismatch",
                        "file_id": item["file_id"],
                        "object_rel_path": item["object_rel_path"],
                        "expected_sha256": item["sha256"],
                        "actual_sha256": actual_sha,
                    }
                )
            struct_ok, struct_reason = validate_file_structure(item["ftype"], data)
            if struct_ok is False:
                failures.append(
                    {
                        "kind": "object_structure_failed",
                        "file_id": item["file_id"],
                        "reason": struct_reason,
                    }
                )
        except FileNotFoundError:
            # Already recorded in metadata loop
            pass

    result = "ok" if not failures else "failed"
    new_integrity = f"{depth}_ok" if result == "ok" else "failed"
    finished_at = utc_now_iso()
    duration_ms = max(0, _now_monotonic_ms() - t0_ms)
    verification_id = new_ulid()

    details = {
        "checked_objects": checked_objects,
        "content_checked_objects": len(content_targets),
        "sample_seed": sample_seed,
        "failed_objects": failures,
        "notes": notes,
        "duration_ms": duration_ms,
    }
    session.execute(
        text(
            """
            INSERT INTO snapshot_verifications (
              id, snapshot_id, depth, result, details_json, started_at, finished_at
            )
            VALUES (:id, :sid, :depth, :res, :det, :st, :fn)
            """
        ),
        {
            "id": verification_id,
            "sid": snapshot_id,
            "depth": depth,
            "res": result,
            "det": canonical_json(details),
            "st": started_at,
            "fn": finished_at,
        },
    )
    session.execute(
        text(
            """
            UPDATE backup_snapshots
            SET integrity_status = :ist, last_verified_at = :lva
            WHERE id = :sid
            """
        ),
        {"ist": new_integrity, "lva": finished_at, "sid": snapshot_id},
    )

    if result == "failed":
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human" if actor != "scheduler" else "system",
            action="backup.verification_failed",
            target_type="backup_snapshot",
            target_id=snapshot_id,
            details={"depth": depth, "failure_count": len(failures)},
        )
        emit_r6_backup_event(
            session,
            endpoint_id=str(endpoint_id),
            sandbox_root=str(sandbox_root),
            scope_id=str(scope_id),
            status="failed",
            reason=f"verification_{depth}_failed_for_{snapshot_id}",
            sse_hub=sse_hub,
        )
    else:
        append_audit_entry(
            session,
            actor=actor,
            actor_type="human" if actor != "scheduler" else "system",
            action="backup.verified",
            target_type="backup_snapshot",
            target_id=snapshot_id,
            details={"depth": depth, "checked_objects": checked_objects},
        )

    if sse_hub is not None:
        sse_hub.publish(
            "backup.snapshot",
            {
                "snapshot_id": snapshot_id,
                "status": "complete",
                "integrity_status": new_integrity,
            },
        )

    return VerificationResult(
        verification_id=verification_id,
        snapshot_id=snapshot_id,
        depth=depth,
        result=result,
        integrity_status=new_integrity,
        checked_objects=checked_objects,
        failed_objects=tuple(failures),
        notes=tuple(notes),
        duration_ms=duration_ms,
    )


def _now_monotonic_ms() -> int:
    import time

    return int(time.monotonic() * 1000)

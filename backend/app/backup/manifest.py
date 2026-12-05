from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.hashing import canonical_sha256


def build_snapshot_manifest(
    *,
    snapshot_id: str,
    scope_id: str,
    prev_snapshot_id: str | None,
    prev_manifest_sha256: str | None,
    started_at: str,
    completed_at: str,
    files: list[dict[str, Any]],
) -> dict[str, Any]:
    """Construct a deterministic canonical manifest dictionary."""
    sorted_files = sorted(files, key=lambda item: str(item["rel_path"]))
    return {
        "snapshot_id": snapshot_id,
        "scope_id": scope_id,
        "prev_snapshot_id": prev_snapshot_id,
        "prev_manifest_sha256": prev_manifest_sha256,
        "started_at": started_at,
        "completed_at": completed_at,
        "file_count": len(sorted_files),
        "total_bytes": sum(int(f["size_bytes"]) for f in sorted_files),
        "files": sorted_files,
    }


def compute_manifest_bytes_sha256(raw_manifest_bytes: bytes) -> tuple[dict[str, Any], str]:
    """Parse raw manifest JSON and compute canonical SHA-256."""
    parsed = json.loads(raw_manifest_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Manifest JSON root must be an object.")
    return parsed, canonical_sha256(parsed)


def list_snapshot_files(
    session: Session,
    *,
    snapshot_id: str,
    limit: int = 50,
    cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """List manifest files for a snapshot with cursor pagination."""
    clauses = ["snapshot_id = :sid"]
    params: dict[str, Any] = {"sid": snapshot_id, "limit_plus_one": limit + 1}
    if cursor is not None:
        clauses.append("rel_path > :cursor_path")
        params["cursor_path"] = cursor

    rows = session.execute(
        text(
            f"""
            SELECT file_id, rel_path, sha256, size_bytes, mtime,
                   entropy, ftype, structure_ok, object_rel_path
            FROM backup_manifest_files
            WHERE {" AND ".join(clauses)}
            ORDER BY rel_path ASC
            LIMIT :limit_plus_one
            """
        ),
        params,
    ).fetchall()
    has_more = len(rows) > limit
    page = rows[:limit]
    items = [
        {
            "file_id": r[0],
            "rel_path_untrusted": r[1],
            "sha256": r[2],
            "size_bytes": int(r[3]),
            "mtime": r[4],
            "entropy": float(r[5]),
            "ftype": r[6],
            "structure_ok": bool(r[7]),
            "object_rel_path": r[8],
        }
        for r in page
    ]
    next_cursor = str(items[-1]["rel_path_untrusted"]) if has_more and items else None
    return items, next_cursor

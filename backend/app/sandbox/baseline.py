from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.entropy import shannon_entropy
from backend.app.core.hashing import sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso, utc_now_iso
from backend.app.sandbox.sandbox_fs import SandboxFS

KNOWN_FTYPES = frozenset({"txt", "csv", "json", "docx", "xlsx", "pdf", "md", "zip"})


def classify_file_type(rel_path: str) -> str:
    """Classify normalized file type from relative path extension."""
    ext = Path(rel_path).suffix.lower().lstrip(".")
    return ext if ext in KNOWN_FTYPES else "other"


@dataclass(frozen=True, slots=True)
class BaselineScanResult:
    """Summary of a FIM baseline scan over a protected scope."""

    scope_id: str
    scanned_count: int
    skipped_files: tuple[str, ...]
    completed_at: str


def scan_scope_baseline(
    session: Session,
    *,
    scope_id: str,
    fs: SandboxFS,
) -> BaselineScanResult:
    """Scan all regular files via SandboxFS and upsert file_baselines rows gracefully."""
    now = utc_now_iso()
    rel_paths = fs.walk_files()
    scanned = 0
    skipped: list[str] = []

    existing_rows = session.execute(
        text("SELECT rel_path, id, first_seen_at FROM file_baselines WHERE scope_id = :scope_id"),
        {"scope_id": scope_id},
    ).fetchall()
    existing_map = {str(r[0]): (str(r[1]), str(r[2])) for r in existing_rows}

    for rel_path in rel_paths:
        try:
            target = fs.resolve_path(rel_path, must_exist=True)
            st = os.lstat(target)
            data = fs.read_bytes(rel_path)
        except (FileNotFoundError, PermissionError, OSError):
            skipped.append(rel_path)
            continue

        digest = sha256_bytes(data)
        entropy = shannon_entropy(data)
        ftype = classify_file_type(rel_path)
        mtime = format_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=UTC))
        existing = existing_map.get(rel_path)
        file_id = existing[0] if existing else new_ulid()
        first_seen_at = existing[1] if existing else now

        session.execute(
            text(
                """
                INSERT INTO file_baselines (
                  id, scope_id, rel_path, sha256, size_bytes, entropy,
                  ftype, mtime, first_seen_at, last_verified_at
                )
                VALUES (
                  :id, :scope_id, :rel_path, :sha256, :size_bytes, :entropy,
                  :ftype, :mtime, :first_seen_at, :last_verified_at
                )
                ON CONFLICT(scope_id, rel_path) DO UPDATE SET
                  sha256 = excluded.sha256,
                  size_bytes = excluded.size_bytes,
                  entropy = excluded.entropy,
                  ftype = excluded.ftype,
                  mtime = excluded.mtime,
                  last_verified_at = excluded.last_verified_at
                """
            ),
            {
                "id": file_id,
                "scope_id": scope_id,
                "rel_path": rel_path,
                "sha256": digest,
                "size_bytes": len(data),
                "entropy": entropy,
                "ftype": ftype,
                "mtime": mtime,
                "first_seen_at": first_seen_at,
                "last_verified_at": now,
            },
        )
        scanned += 1

    return BaselineScanResult(
        scope_id=scope_id,
        scanned_count=scanned,
        skipped_files=tuple(skipped),
        completed_at=now,
    )

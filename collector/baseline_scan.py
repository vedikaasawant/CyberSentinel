from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.app.core.entropy import shannon_entropy
from backend.app.core.hashing import sha256_bytes
from backend.app.core.time import format_utc_iso
from backend.app.sandbox.baseline import classify_file_type
from backend.app.sandbox.sandbox_fs import SandboxFS


def collect_sandbox_file_metadata(fs: SandboxFS, rel_path: str) -> dict[str, Any] | None:
    """Safely read metadata (sha256, size, entropy, ftype, mtime) for one sandbox file."""
    try:
        target = fs.resolve_path(rel_path, must_exist=True)
        st = os.lstat(target)
        data = fs.read_bytes(rel_path)
    except (FileNotFoundError, PermissionError, OSError):
        return None

    return {
        "rel_path": rel_path,
        "sha256": sha256_bytes(data),
        "size_bytes": len(data),
        "entropy": shannon_entropy(data),
        "ftype": classify_file_type(rel_path),
        "mtime": format_utc_iso(datetime.fromtimestamp(st.st_mtime, tz=UTC)),
    }


def scan_sandbox_inventory(sandbox_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Scan all regular sandbox files via SandboxFS, returning metadata and skipped paths."""
    fs = SandboxFS(sandbox_root)
    items: list[dict[str, Any]] = []
    skipped: list[str] = []
    for rel in fs.walk_files():
        meta = collect_sandbox_file_metadata(fs, rel)
        if meta is None:
            skipped.append(rel)
        else:
            items.append(meta)
    return items, skipped

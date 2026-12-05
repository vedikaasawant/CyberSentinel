from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from threading import Lock
from typing import Any

from backend.app.core.time import utc_now_iso
from backend.app.sandbox.baseline import classify_file_type
from backend.app.sandbox.paths import SENTINEL_FILENAME, SandboxBoundaryError
from backend.app.sandbox.reparse import is_reparse_or_symlink
from backend.app.sandbox.sandbox_fs import SandboxFS
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from collector.baseline_scan import collect_sandbox_file_metadata, scan_sandbox_inventory

_IGNORED_FILENAMES = frozenset({SENTINEL_FILENAME, ".sandbox_manifest.json"})


class SandboxWatchHandler(FileSystemEventHandler):
    """Watchdog event handler strictly confined to a validated SandboxFS root."""

    def __init__(
        self,
        fs: SandboxFS,
        emit: Callable[[str, dict[str, Any]], None],
    ) -> None:
        super().__init__()
        self._fs = fs
        self._emit = emit
        self._lock = Lock()
        self._known: dict[str, dict[str, Any]] = {}
        self._recently_deleted: dict[str, tuple[float, dict[str, Any]]] = {}
        items, _ = scan_sandbox_inventory(fs.root)
        for item in items:
            self._known[str(item["rel_path"])] = item

    def _to_rel_path(self, raw_path: str) -> str | None:
        p = Path(raw_path)
        name = p.name
        if name in _IGNORED_FILENAMES or name.startswith(".cs_tmp_"):
            return None
        try:
            rel = p.resolve().relative_to(self._fs.root).as_posix()
        except Exception:
            return None
        if not rel or rel == ".":
            return None
        return rel

    def _read_safe_meta(self, rel_path: str) -> dict[str, Any] | None:
        try:
            target = self._fs.resolve_path(rel_path, must_exist=True)
            if is_reparse_or_symlink(target):
                return None
            return collect_sandbox_file_metadata(self._fs, rel_path)
        except (SandboxBoundaryError, FileNotFoundError, PermissionError, OSError):
            return None

    def _handle_upsert_path(self, rel: str) -> None:
        meta = self._read_safe_meta(rel)
        if meta is None:
            return
        now_m = time.monotonic()
        with self._lock:
            prev = self._known.get(rel)
            if prev is None:
                recent = self._recently_deleted.pop(rel, None)
                if recent is not None and (now_m - recent[0]) < 2.0:
                    prev = recent[1]
            if prev and prev.get("sha256") == meta["sha256"]:
                self._known[rel] = meta
                return
            self._known[rel] = meta
        if prev is None:
            self._emit(
                "file_create",
                {
                    "rel_path": rel,
                    "sha256": meta["sha256"],
                    "size_bytes": meta["size_bytes"],
                    "entropy_after": meta["entropy"],
                    "ftype": meta["ftype"],
                    "ts": utc_now_iso(),
                },
            )
            return
        self._emit(
            "file_modify",
            {
                "rel_path": rel,
                "sha256_before": prev.get("sha256"),
                "sha256": meta["sha256"],
                "size_bytes": meta["size_bytes"],
                "entropy_before": prev.get("entropy"),
                "entropy_after": meta["entropy"],
                "ftype": meta["ftype"],
            },
        )

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        rel = self._to_rel_path(str(event.src_path))
        if rel:
            self._handle_upsert_path(rel)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        rel = self._to_rel_path(str(event.src_path))
        if rel:
            self._handle_upsert_path(rel)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        rel = self._to_rel_path(str(event.src_path))
        if not rel:
            return
        with self._lock:
            prev = self._known.pop(rel, None)
            if prev is not None:
                self._recently_deleted[rel] = (time.monotonic(), prev)
        self._emit(
            "file_delete",
            {
                "rel_path": rel,
                "sha256_before": prev.get("sha256") if prev else None,
                "entropy_before": prev.get("entropy") if prev else None,
                "ftype": prev.get("ftype") if prev else classify_file_type(rel),
            },
        )

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        src_name = Path(str(event.src_path)).name
        new_rel = self._to_rel_path(str(getattr(event, "dest_path", "")))
        if src_name.startswith(".cs_tmp_") and new_rel:
            # Atomic temp-file replacement via os.replace reports as move on Windows
            self._handle_upsert_path(new_rel)
            return
        old_rel = self._to_rel_path(str(event.src_path))
        if not old_rel or not new_rel:
            return
        meta = self._read_safe_meta(new_rel)
        now_m = time.monotonic()
        with self._lock:
            prev = self._known.pop(old_rel, None)
            if prev is None:
                recent = self._recently_deleted.pop(old_rel, None)
                if recent is not None and (now_m - recent[0]) < 2.0:
                    prev = recent[1]
            if meta is not None:
                self._known[new_rel] = meta
        payload: dict[str, Any] = {
            "old_rel_path": old_rel,
            "new_rel_path": new_rel,
            "sha256_before": prev.get("sha256") if prev else None,
            "entropy_before": prev.get("entropy") if prev else None,
            "ftype": prev.get("ftype") if prev else classify_file_type(old_rel),
        }
        if meta is not None:
            payload["sha256"] = meta["sha256"]
            payload["entropy_after"] = meta["entropy"]
            payload["size_bytes"] = meta["size_bytes"]
        self._emit("file_rename", payload)


def start_sandbox_observer(
    sandbox_root: Path,
    emit: Callable[[str, dict[str, Any]], None],
) -> Observer:  # type: ignore[valid-type]
    """Start a watchdog Observer for the validated SandboxFS directory."""
    fs = SandboxFS(sandbox_root)
    handler = SandboxWatchHandler(fs, emit)
    observer = Observer()
    observer.schedule(handler, str(fs.root), recursive=True)
    observer.start()
    return observer

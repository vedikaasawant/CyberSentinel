from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Any

from backend.app.sandbox.paths import (
    ALLOWED_RESTORE_EXTENSIONS,
    MAX_FILE_BYTES,
    SENTINEL_FILENAME,
    SandboxBoundaryError,
    is_unsafe_root_directory,
    validate_relative_path,
)
from backend.app.sandbox.reparse import (
    ensure_no_reparse_in_chain,
    is_reparse_or_symlink,
    verify_open_handle_path,
)

AuditCallback = Callable[[str, dict[str, Any]], None]


class SandboxFS:
    """Mandatory filesystem boundary enforcing sentinel, relative paths, and reparse checks."""

    def __init__(
        self,
        root: Path | str,
        *,
        sentinel_filename: str = SENTINEL_FILENAME,
        max_file_bytes: int = MAX_FILE_BYTES,
        audit_callback: AuditCallback | None = None,
    ) -> None:
        raw_root = Path(root)
        if not raw_root.exists() or not raw_root.is_dir():
            raise SandboxBoundaryError(f"Sandbox root '{raw_root}' does not exist or is not a dir.")
        if is_reparse_or_symlink(raw_root):
            raise SandboxBoundaryError(f"Sandbox root '{raw_root}' cannot be a reparse point.")
        if is_unsafe_root_directory(raw_root):
            raise SandboxBoundaryError(f"Sandbox root '{raw_root}' is a forbidden directory.")

        sentinel_path = raw_root / sentinel_filename
        if not sentinel_path.is_file() or is_reparse_or_symlink(sentinel_path):
            raise SandboxBoundaryError(
                f"Sandbox root '{raw_root}' is missing regular sentinel '{sentinel_filename}'."
            )

        self._root = Path(os.path.realpath(raw_root))
        self._root_norm = os.path.normcase(str(self._root))
        self._sentinel = sentinel_filename
        self._max_file_bytes = max_file_bytes
        self._audit = audit_callback

    @property
    def root(self) -> Path:
        """Canonical sandbox root Path."""
        return self._root

    def _emit_audit(self, action: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit(action, details)

    def resolve_path(self, rel_path: str, *, must_exist: bool = False) -> Path:
        """Resolve a validated relative path inside sandbox root without reparse traversal."""
        try:
            normalized, parts = validate_relative_path(rel_path)
            if parts[0] == self._sentinel:
                raise SandboxBoundaryError("Access to sandbox sentinel file is forbidden.")
            ensure_no_reparse_in_chain(self._root, parts)
            candidate = self._root.joinpath(*parts)
            real_candidate = os.path.realpath(candidate)
            cand_norm = os.path.normcase(real_candidate)
            if os.path.commonpath([self._root_norm, cand_norm]) != self._root_norm:
                raise SandboxBoundaryError(f"Path '{normalized}' escapes sandbox root.")
            if cand_norm == self._root_norm:
                raise SandboxBoundaryError("Path resolves to sandbox root itself.")
            target = Path(real_candidate)
            if must_exist and not target.exists():
                raise FileNotFoundError(f"Sandbox file '{normalized}' does not exist.")
            return target
        except SandboxBoundaryError as exc:
            self._emit_audit("sandbox.boundary_denied", {"rel_path": rel_path, "reason": str(exc)})
            raise
        except Exception as exc:
            if exc.__class__.__name__ == "ReparsePointError":
                self._emit_audit(
                    "sandbox.reparse_denied", {"rel_path": rel_path, "reason": str(exc)}
                )
            raise

    @contextmanager
    def open_read(self, rel_path: str) -> Generator[IO[bytes], None, None]:
        """Open an existing regular sandbox file for binary reading after handle verification."""
        target = self.resolve_path(rel_path, must_exist=True)
        if not target.is_file() or is_reparse_or_symlink(target):
            raise SandboxBoundaryError(f"'{rel_path}' is not a regular file.")
        size = os.lstat(target).st_size
        if size > self._max_file_bytes:
            raise SandboxBoundaryError(
                f"File '{rel_path}' ({size} bytes) exceeds limit ({self._max_file_bytes})."
            )
        with target.open("rb") as fh:
            verify_open_handle_path(fh, target)
            yield fh

    def read_bytes(self, rel_path: str) -> bytes:
        """Read bytes from an existing sandbox file within size and boundary limits."""
        with self.open_read(rel_path) as fh:
            data = fh.read(self._max_file_bytes + 1)
        if len(data) > self._max_file_bytes:
            raise SandboxBoundaryError(f"File '{rel_path}' exceeds size limit.")
        return data

    def write_bytes_atomic(
        self,
        rel_path: str,
        data: bytes,
        *,
        allowed_extensions: frozenset[str] | None = None,
        create_parents: bool = True,
    ) -> Path:
        """Atomically write bytes into sandbox after checking limits, extensions, and handle."""
        if len(data) > self._max_file_bytes:
            raise SandboxBoundaryError(f"Payload exceeds {self._max_file_bytes} byte limit.")

        normalized, parts = validate_relative_path(rel_path)
        if allowed_extensions is not None:
            ext = Path(normalized).suffix.lower()
            if ext not in allowed_extensions:
                raise SandboxBoundaryError(f"Extension '{ext}' is not allowlisted for write.")

        target = self.resolve_path(normalized, must_exist=False)
        if create_parents:
            # Ensure every existing parent is safe before creating missing subdirs
            curr = self._root
            for parent_part in parts[:-1]:
                curr = curr / parent_part
                if curr.exists():
                    if is_reparse_or_symlink(curr) or not curr.is_dir():
                        raise SandboxBoundaryError(f"Unsafe parent directory '{parent_part}'.")
                else:
                    curr.mkdir(exist_ok=True)
        elif not target.parent.is_dir():
            raise SandboxBoundaryError(f"Parent directory for '{normalized}' does not exist.")

        tmp_name = f".cs_tmp_{secrets.token_hex(8)}"
        tmp_path = target.parent / tmp_name
        try:
            with tmp_path.open("wb") as fh:
                verify_open_handle_path(fh, tmp_path)
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            ensure_no_reparse_in_chain(self._root, parts)
            os.replace(tmp_path, target)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        return target

    def rename_within_sandbox(self, src_rel: str, dst_rel: str) -> Path:
        """Rename a file inside the sandbox after validating both endpoints."""
        src_path = self.resolve_path(src_rel, must_exist=True)
        dst_path = self.resolve_path(dst_rel, must_exist=False)
        if not src_path.is_file():
            raise SandboxBoundaryError(f"Source '{src_rel}' is not a regular file.")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        os.replace(src_path, dst_path)
        return dst_path

    def walk_files(self, *, include_hidden_metadata: bool = False) -> list[str]:
        """List relative paths of regular files in sandbox without following symlinks/junctions."""
        results: list[str] = []

        def _walk(dir_path: Path, prefix: str) -> None:
            with os.scandir(dir_path) as it:
                entries = sorted(it, key=lambda e: e.name)
            for entry in entries:
                entry_path = Path(entry.path)
                if is_reparse_or_symlink(entry_path):
                    self._emit_audit(
                        "sandbox.reparse_skipped",
                        {"rel_path": f"{prefix}{entry.name}"},
                    )
                    continue
                if entry.name == self._sentinel:
                    continue
                if not include_hidden_metadata and entry.name == ".sandbox_manifest.json":
                    continue
                if entry.name.startswith(".cs_tmp_"):
                    continue
                rel = f"{prefix}{entry.name}"
                if entry.is_dir(follow_symlinks=False):
                    _walk(entry_path, f"{rel}/")
                elif entry.is_file(follow_symlinks=False):
                    results.append(rel)

        _walk(self._root, "")
        return results

    @staticmethod
    def default_restore_extensions() -> frozenset[str]:
        """Expose allowed extensions for validated restoration writes."""
        return ALLOWED_RESTORE_EXTENSIONS

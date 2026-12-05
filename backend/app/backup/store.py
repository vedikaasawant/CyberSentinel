from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from backend.app.core.hashing import canonical_json, canonical_sha256, sha256_bytes
from backend.app.sandbox.paths import SandboxBoundaryError, validate_relative_path
from backend.app.sandbox.reparse import (
    ensure_no_reparse_in_chain,
    is_reparse_or_symlink,
    verify_open_handle_path,
)

REPO_SENTINEL = ".cybersentinel_backup_repo"


class BackupStorageError(Exception):
    """Raised when backup repository boundary or storage integrity invariants fail."""


class BackupCorruptionError(BackupStorageError):
    """Raised when an existing content-addressed object mismatches its SHA-256."""


@dataclass(frozen=True, slots=True)
class ObjectWriteResult:
    """Result of storing a content-addressed blob."""

    sha256: str
    size_bytes: int
    object_rel_path: str
    deduplicated: bool


class BackupStore:
    """Validated local content-addressed object store.

    Honest security note (Blueprint Section 13.6):
    This directory is write-once by application convention and tamper-evident via
    SHA-256 manifests and chains; it resides on a user-writable filesystem and is
    neither immutable nor ransomware-proof.
    """

    def __init__(self, repo_root: Path | str) -> None:
        raw_root = Path(repo_root)
        raw_root.mkdir(parents=True, exist_ok=True)
        if is_reparse_or_symlink(raw_root) or not raw_root.is_dir():
            raise BackupStorageError(f"Unsafe backup repo root '{raw_root}'.")
        self._root = Path(os.path.realpath(raw_root))
        self._root_norm = os.path.normcase(str(self._root))

        for sub in ("objects", "manifests", "tmp"):
            sub_dir = self._root / sub
            sub_dir.mkdir(exist_ok=True)
            if is_reparse_or_symlink(sub_dir):
                raise BackupStorageError(f"Reparse point detected in '{sub_dir}'.")

        sentinel = self._root / REPO_SENTINEL
        if not sentinel.exists():
            sentinel.write_text("cybersentinel-backup-repo-v1\n", encoding="utf-8")

    @property
    def root(self) -> Path:
        return self._root

    def resolve_repo_path(self, rel_path: str) -> Path:
        """Resolve a relative path inside backup_repo safely without reparse points."""
        try:
            normalized, parts = validate_relative_path(rel_path)
        except SandboxBoundaryError as exc:
            raise BackupStorageError(f"Invalid repository path '{rel_path}': {exc}") from exc
        ensure_no_reparse_in_chain(self._root, parts)
        candidate = self._root.joinpath(*parts)
        real_candidate = os.path.realpath(candidate)
        if os.path.normcase(real_candidate) == self._root_norm:
            raise BackupStorageError("Path resolves to repo root.")
        if (
            os.path.commonpath([self._root_norm, os.path.normcase(real_candidate)])
            != self._root_norm
        ):
            raise BackupStorageError(f"Path '{normalized}' escapes backup repo.")
        return Path(real_candidate)

    def put_object(self, data: bytes) -> ObjectWriteResult:
        """Store data by SHA-256 atomically; deduplicate without overwriting existing objects."""
        digest = sha256_bytes(data)
        obj_rel = f"objects/{digest[:2]}/{digest}"
        obj_path = self.resolve_repo_path(obj_rel)
        obj_path.parent.mkdir(parents=True, exist_ok=True)

        if obj_path.exists():
            if is_reparse_or_symlink(obj_path) or not obj_path.is_file():
                raise BackupStorageError(f"Unsafe object entry '{obj_rel}'.")
            existing_bytes = self.read_object(obj_rel)
            if len(existing_bytes) != len(data) or sha256_bytes(existing_bytes) != digest:
                raise BackupCorruptionError(
                    f"Existing content-addressed object '{obj_rel}' failed SHA-256 verification."
                )
            return ObjectWriteResult(
                sha256=digest,
                size_bytes=len(data),
                object_rel_path=obj_rel,
                deduplicated=True,
            )

        tmp_rel = f"tmp/obj_{secrets.token_hex(8)}.tmp"
        tmp_path = self.resolve_repo_path(tmp_rel)
        try:
            with tmp_path.open("wb") as fh:
                verify_open_handle_path(fh, tmp_path)
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, obj_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

        return ObjectWriteResult(
            sha256=digest,
            size_bytes=len(data),
            object_rel_path=obj_rel,
            deduplicated=False,
        )

    def read_object(self, object_rel_path: str) -> bytes:
        """Read bytes of a stored object safely."""
        obj_path = self.resolve_repo_path(object_rel_path)
        if not obj_path.is_file() or is_reparse_or_symlink(obj_path):
            raise FileNotFoundError(f"Missing backup object '{object_rel_path}'.")
        with obj_path.open("rb") as fh:
            verify_open_handle_path(fh, obj_path)
            return fh.read()

    def object_stat_size(self, object_rel_path: str) -> int:
        """Return size of a stored object without reading full contents."""
        obj_path = self.resolve_repo_path(object_rel_path)
        if not obj_path.is_file() or is_reparse_or_symlink(obj_path):
            raise FileNotFoundError(f"Missing backup object '{object_rel_path}'.")
        return int(os.lstat(obj_path).st_size)

    def write_manifest_atomic(self, snapshot_id: str, manifest_data: dict[str, object]) -> str:
        """Write canonical manifest JSON atomically and return its SHA-256 digest."""
        canonical = canonical_json(manifest_data)
        digest = canonical_sha256(manifest_data)
        man_rel = f"manifests/{snapshot_id}.json"
        man_path = self.resolve_repo_path(man_rel)
        tmp_rel = f"tmp/man_{snapshot_id}_{secrets.token_hex(4)}.tmp"
        tmp_path = self.resolve_repo_path(tmp_rel)
        try:
            with tmp_path.open("wb") as fh:
                verify_open_handle_path(fh, tmp_path)
                fh.write((canonical + "\n").encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, man_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
        return digest

    def read_manifest(self, snapshot_id: str) -> bytes:
        """Read raw manifest file bytes safely."""
        man_path = self.resolve_repo_path(f"manifests/{snapshot_id}.json")
        if not man_path.is_file() or is_reparse_or_symlink(man_path):
            raise FileNotFoundError(f"Missing manifest for snapshot '{snapshot_id}'.")
        with man_path.open("rb") as fh:
            verify_open_handle_path(fh, man_path)
            return fh.read()

    def sweep_tmp_orphans(self) -> list[str]:
        """Remove orphaned temp files exclusively inside backup_repo/tmp/."""
        tmp_dir = self._root / "tmp"
        removed: list[str] = []
        if not tmp_dir.is_dir() or is_reparse_or_symlink(tmp_dir):
            return removed
        with os.scandir(tmp_dir) as it:
            for entry in it:
                p = Path(entry.path)
                if is_reparse_or_symlink(p):
                    continue
                if entry.is_file(follow_symlinks=False):
                    p.unlink(missing_ok=True)
                    removed.append(entry.name)
        return removed

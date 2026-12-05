from __future__ import annotations

import os
import re
from pathlib import Path

SENTINEL_FILENAME = ".cybersentinel_sandbox"
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB per Blueprint Section 13.2
MAX_REL_PATH_LEN = 240

ALLOWED_RESTORE_EXTENSIONS = frozenset({".txt", ".csv", ".json", ".docx", ".xlsx", ".pdf", ".md"})

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


class SandboxError(Exception):
    """Base error raised when a sandbox boundary or safety invariant fails."""


class SandboxBoundaryError(SandboxError):
    """Raised when a path escapes or violates sandbox boundary rules."""


class ReparsePointError(SandboxError):
    """Raised when a symlink, junction, or Windows reparse point is encountered."""


def is_unsafe_root_directory(root: Path) -> bool:
    """Reject drive roots, user home, repository root, and OS system directories."""
    resolved = Path(os.path.realpath(root))
    if resolved.parent == resolved:
        return True

    norm = os.path.normcase(str(resolved))
    forbidden_exact = {
        os.path.normcase(os.path.realpath(Path.home())),
        os.path.normcase(os.path.realpath(Path(__file__).resolve().parents[3])),
    }
    if norm in forbidden_exact:
        return True

    system_roots = [
        os.environ.get("SystemRoot", r"C:\Windows"),
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        os.environ.get("ProgramData", r"C:\ProgramData"),
    ]
    for sys_dir in system_roots:
        if not sys_dir:
            continue
        sys_norm = os.path.normcase(os.path.realpath(sys_dir))
        try:
            common = os.path.commonpath([sys_norm, norm])
        except ValueError:
            continue
        if common == sys_norm:
            return True

    return False


def validate_relative_path(rel_path: str) -> tuple[str, tuple[str, ...]]:
    """Validate and normalize a sandbox-relative path; fail closed on any suspicious pattern."""
    if not isinstance(rel_path, str) or not rel_path:
        raise SandboxBoundaryError("Relative path must be a non-empty string.")
    if len(rel_path) > MAX_REL_PATH_LEN:
        raise SandboxBoundaryError(f"Relative path exceeds {MAX_REL_PATH_LEN} characters.")
    if "\x00" in rel_path or any(ord(ch) < 32 for ch in rel_path):
        raise SandboxBoundaryError("Relative path contains control or null characters.")
    if rel_path.startswith(("/", "\\")):
        raise SandboxBoundaryError("Absolute or UNC paths are forbidden.")
    if _DRIVE_PREFIX_RE.match(rel_path):
        raise SandboxBoundaryError("Drive-qualified paths are forbidden.")
    if ":" in rel_path:
        raise SandboxBoundaryError("Colons and Alternate Data Streams (ADS) are forbidden.")

    unified = rel_path.replace("\\", "/")
    if "//" in unified:
        raise SandboxBoundaryError("Empty path segments or UNC-style slashes are forbidden.")

    parts = unified.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise SandboxBoundaryError(f"Invalid path component '{part}'.")
        if part.endswith((" ", ".")):
            raise SandboxBoundaryError(f"Trailing spaces or dots are forbidden in '{part}'.")
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise SandboxBoundaryError(f"Windows reserved device name '{part}' is forbidden.")

    return "/".join(parts), tuple(parts)

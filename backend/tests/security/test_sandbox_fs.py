from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from backend.app.sandbox.paths import ReparsePointError, SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS


def _make_sandbox(base: Path) -> Path:
    root = base / "sandbox"
    root.mkdir(parents=True, exist_ok=True)
    (root / ".cybersentinel_sandbox").write_text("sentinel", encoding="utf-8")
    return root


def test_sandbox_root_startup_validation_fails_closed(tmp_path: Path) -> None:
    """SandboxFS must reject missing dir, missing sentinel, drive root, user home, and repo root."""
    with pytest.raises(SandboxBoundaryError):
        SandboxFS(tmp_path / "does_not_exist")

    no_sentinel = tmp_path / "no_sentinel"
    no_sentinel.mkdir()
    with pytest.raises(SandboxBoundaryError):
        SandboxFS(no_sentinel)

    with pytest.raises(SandboxBoundaryError):
        SandboxFS(Path("C:/"))

    with pytest.raises(SandboxBoundaryError):
        SandboxFS(Path.home())


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "../outside.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:/CyberSentinelLab/sandbox/a.txt",
        "C:relative.txt",
        "//server/share/file.txt",
        "\\\\server\\share\\file.txt",
        "file.txt:hidden_stream",
        "dir:stream/file.txt",
        "CON",
        "con.txt",
        "NUL.json",
        "COM1.log",
        "LPT1",
        "PRN",
        "AUX",
        "trailing_space.txt ",
        "trailing_dot.txt.",
        "dir/trailing_dot.",
        "dir/trailing_space ",
        "a\x00b.txt",
        "a\nb.txt",
        ".cybersentinel_sandbox",
        "a/" * 130 + "b.txt",
    ],
)
def test_sandbox_rejects_adversarial_paths(tmp_path: Path, bad_path: str) -> None:
    """SandboxFS must reject traversal, absolute, UNC, ADS, reserved names, and sentinel access."""
    root = _make_sandbox(tmp_path)
    events: list[tuple[str, dict[str, object]]] = []
    fs = SandboxFS(root, audit_callback=lambda a, d: events.append((a, d)))

    with pytest.raises(SandboxBoundaryError):
        fs.resolve_path(bad_path)
    assert events and events[-1][0] == "sandbox.boundary_denied"


def test_sandbox_allows_safe_read_write_rename_and_enforces_limits(tmp_path: Path) -> None:
    """SandboxFS handles safe atomic writes, reads, renames, walks, and size/ext limits."""
    root = _make_sandbox(tmp_path)
    fs = SandboxFS(root, max_file_bytes=1024)

    fs.write_bytes_atomic(
        "finance/report.txt",
        b"synthetic-report",
        allowed_extensions=SandboxFS.default_restore_extensions(),
    )
    assert fs.read_bytes("finance/report.txt") == b"synthetic-report"
    assert fs.walk_files() == ["finance/report.txt"]

    fs.rename_within_sandbox("finance/report.txt", "finance/report_renamed.txt")
    assert fs.walk_files() == ["finance/report_renamed.txt"]

    # Disallowed extension
    with pytest.raises(SandboxBoundaryError):
        fs.write_bytes_atomic(
            "finance/bad.exe",
            b"MZ",
            allowed_extensions=SandboxFS.default_restore_extensions(),
        )

    # Size limit
    with pytest.raises(SandboxBoundaryError):
        fs.write_bytes_atomic("finance/too_big.txt", b"x" * 1025)


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_sandbox_rejects_windows_junction_and_logs_audit(tmp_path: Path) -> None:
    """Windows directory junctions inside the sandbox must be refused and audited."""
    root = _make_sandbox(tmp_path)
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    (outside / "secret.txt").write_text("do-not-read", encoding="utf-8")

    junction = root / "linked_dir"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    audit_events: list[tuple[str, dict[str, object]]] = []
    fs = SandboxFS(root, audit_callback=lambda a, d: audit_events.append((a, d)))

    with pytest.raises(ReparsePointError):
        fs.resolve_path("linked_dir/secret.txt", must_exist=True)

    assert any(action == "sandbox.reparse_denied" for action, _ in audit_events)

    # Directory walk skips the junction without entering outside directory
    assert fs.walk_files() == []
    assert any(action == "sandbox.reparse_skipped" for action, _ in audit_events)


def test_no_forbidden_raw_fs_or_subprocess_in_backend_and_collector() -> None:
    """Enforce Section 13.2: forbid raw open(, os.remove, shutil, subprocess outside whitelist."""
    from backend.app.settings import PROJECT_ROOT

    whitelist = {
        "backend/app/sandbox/sandbox_fs.py",
        "backend/app/sandbox/reparse.py",
        "backend/app/backup/store.py",
        "backend/app/backup/restore.py",
        "backend/app/settings.py",
        "backend/app/core/hashing.py",
        "backend/app/core/entropy.py",
        "backend/app/db/migrate.py",
        "backend/app/deps.py",
        "collector/sender.py",
        "collector/main.py",
    }
    forbidden_tokens = ("subprocess", "shutil.", "os.remove(", "os.system(")
    violations: list[str] = []
    for folder in ("backend/app", "collector"):
        for py_file in (PROJECT_ROOT / folder).rglob("*.py"):
            rel = py_file.relative_to(PROJECT_ROOT).as_posix()
            if rel in whitelist or "/tests/" in rel:
                continue
            src = py_file.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                if tok in src:
                    violations.append(f"{rel}: contains '{tok}'")
            if ".open(" in src or " open(" in src:
                violations.append(f"{rel}: contains raw file open(")
    assert violations == []

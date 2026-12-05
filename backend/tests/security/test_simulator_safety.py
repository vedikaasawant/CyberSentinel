from __future__ import annotations

from pathlib import Path

import pytest
from lab.make_sandbox import generate_sandbox
from lab.simulate import SimulatorSafetyError, run_scenario, undo_simulation

from backend.app.core.hashing import sha256_bytes
from backend.app.sandbox.paths import SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS


def test_make_sandbox_reproducible_and_valid_formats(tmp_path: Path) -> None:
    """Generator creates 30 deterministic synthetic files across all blueprint formats."""
    sb1 = tmp_path / "sb1"
    sb2 = tmp_path / "sb2"
    m1 = generate_sandbox(sb1, seed=42, init_sentinel=True)
    m2 = generate_sandbox(sb2, seed=42, init_sentinel=True)

    assert m1["file_count"] == 30
    assert m1["files"].keys() == m2["files"].keys()
    for rel, info in m1["files"].items():
        # Text, csv, json, xlsx, pdf are byte-identical across runs with the same seed
        if info["ftype"] in ("txt", "csv", "json", "xlsx"):
            assert info["sha256"] == m2["files"][rel]["sha256"]


def test_simulator_safety_guards_and_reversible_s01(tmp_path: Path) -> None:
    """Simulator must refuse unsafe dirs or LAB_MODE=false and undo S01 losslessly."""
    non_sandbox = tmp_path / "not_a_sandbox"
    non_sandbox.mkdir()
    with pytest.raises(SandboxBoundaryError):
        run_scenario("S01", non_sandbox, lab_mode=True, delay_s=0)

    sb = tmp_path / "sandbox"
    manifest = generate_sandbox(sb, seed=7, init_sentinel=True)

    # LAB_MODE=false refused
    with pytest.raises(SimulatorSafetyError, match="LAB_MODE"):
        run_scenario("S01", sb, lab_mode=False, delay_s=0)

    # Unknown scenario refused
    with pytest.raises(SimulatorSafetyError, match="allowlist"):
        run_scenario("S99", sb, lab_mode=True, delay_s=0)

    # Non-manifest foreign file inside sandbox refused
    foreign = sb / "unexpected_user_file.txt"
    foreign.write_text("foreign", encoding="utf-8")
    with pytest.raises(SimulatorSafetyError, match="non-manifest"):
        run_scenario("S01", sb, lab_mode=True, delay_s=0)
    foreign.unlink()

    # S01 executes reversibly and undo restores exact original SHA-256 hashes
    res = run_scenario("S01", sb, lab_mode=True, delay_s=0)
    assert res["transformed_count"] == 15
    assert res["renamed_count"] == 15

    undo_res = undo_simulation(sb, lab_mode=True)
    assert undo_res["undone"] is True
    assert undo_res["hash_mismatches"] == []

    fs = SandboxFS(sb)
    for rel, meta in manifest["files"].items():
        assert sha256_bytes(fs.read_bytes(rel)) == meta["sha256"]

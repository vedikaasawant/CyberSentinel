from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.time import utc_now_iso
from backend.app.sandbox.paths import SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import get_settings

SIM_STATE_FILE = ".sim_state.json"
MANIFEST_FILE = ".sandbox_manifest.json"
VALID_SCENARIOS = frozenset({"S01", "S02", "S03", "S04", "S06", "S08", "S09", "S10"})


class SimulatorSafetyError(Exception):
    """Raised when simulator safety preconditions (LAB_MODE, sentinel, manifest) fail."""


def _keystream(seed_token: str, rel_path: str, length: int) -> bytes:
    """Generate a deterministic, reversible XOR keystream of exact byte length."""
    chunks: list[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hashlib.sha256(f"{seed_token}:{rel_path}:{counter}".encode()).digest()
        chunks.append(block)
        total += len(block)
        counter += 1
    return b"".join(chunks)[:length]


def _xor_transform(data: bytes, seed_token: str, rel_path: str) -> bytes:
    ks = _keystream(seed_token, rel_path, len(data))
    return bytes(b ^ k for b, k in zip(data, ks, strict=True))


def _load_manifest_and_verify_sandbox(
    fs: SandboxFS,
    *,
    lab_mode: bool,
) -> dict[str, Any]:
    """Enforce Blueprint Section 13.10 safety checks before touching any file."""
    if not lab_mode:
        raise SimulatorSafetyError("Simulator refused: LAB_MODE must be true.")

    manifest_path = fs.root / MANIFEST_FILE
    if not manifest_path.is_file():
        raise SimulatorSafetyError(
            f"Simulator refused: missing '{MANIFEST_FILE}'. Run lab/make_sandbox.py first."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_files = set(manifest.get("files", {}).keys())

    sim_state_path = fs.root / SIM_STATE_FILE
    sim_extra: set[str] = set()
    if sim_state_path.is_file():
        st = json.loads(sim_state_path.read_text(encoding="utf-8"))
        sim_extra.update(st.get("created_files", []))
        for item in st.get("renamed", []):
            sim_extra.add(item["dst"])

    allowed_files = manifest_files | sim_extra | {SIM_STATE_FILE}
    actual_files = set(fs.walk_files(include_hidden_metadata=False))
    unexpected = sorted(actual_files - allowed_files)
    if unexpected:
        raise SimulatorSafetyError(
            f"Simulator refused: non-manifest files detected in sandbox: {unexpected[:5]}"
        )
    return manifest


def _save_sim_state(fs: SandboxFS, state: dict[str, Any]) -> None:
    fs.write_bytes_atomic(SIM_STATE_FILE, (canonical_json(state) + "\n").encode("utf-8"))


def _load_sim_state(fs: SandboxFS) -> dict[str, Any]:
    path = fs.root / SIM_STATE_FILE
    if not path.is_file():
        return {"transformed": [], "renamed": [], "created_files": []}
    return json.loads(path.read_text(encoding="utf-8"))


def undo_simulation(sandbox_root: Path, *, lab_mode: bool) -> dict[str, Any]:
    """Reverse all simulator mutations inside sandbox_root and verify manifest hashes."""
    fs = SandboxFS(sandbox_root)
    manifest = _load_manifest_and_verify_sandbox(fs, lab_mode=lab_mode)
    state = _load_sim_state(fs)

    # Reverse renames first
    for pair in reversed(state.get("renamed", [])):
        src_rel = pair["src"]
        dst_rel = pair["dst"]
        if (fs.root / dst_rel).is_file():
            fs.rename_within_sandbox(dst_rel, src_rel)

    # Reverse byte transformations
    for item in reversed(state.get("transformed", [])):
        rel = item["rel_path"]
        mode = item["mode"]
        if not (fs.root / rel).is_file():
            continue
        if mode == "xor_keystream":
            restored = _xor_transform(fs.read_bytes(rel), item["seed_token"], rel)
            fs.write_bytes_atomic(rel, restored)
        elif mode == "append_line":
            raw = fs.read_bytes(rel)
            suffix = item["appended"].encode("utf-8")
            if raw.endswith(suffix):
                fs.write_bytes_atomic(rel, raw[: -len(suffix)])

    # Remove synthetic S09 files created by simulator
    for rel in state.get("created_files", []):
        target = fs.resolve_path(rel)
        if target.is_file():
            target.unlink()

    sim_file = fs.root / SIM_STATE_FILE
    if sim_file.is_file():
        sim_file.unlink()

    # Verify manifest hashes match
    mismatches: list[str] = []
    for rel, meta in manifest.get("files", {}).items():
        if sha256_bytes(fs.read_bytes(rel)) != meta["sha256"]:
            mismatches.append(rel)

    return {"undone": True, "hash_mismatches": mismatches}


def run_scenario(
    scenario_id: str,
    sandbox_root: Path,
    *,
    lab_mode: bool,
    delay_s: float = 0.05,
) -> dict[str, Any]:
    """Execute an allowlisted benign simulation scenario strictly inside SandboxFS."""
    sid = scenario_id.upper()
    if sid not in VALID_SCENARIOS:
        raise SimulatorSafetyError(f"Scenario '{scenario_id}' is not in allowlist.")

    fs = SandboxFS(sandbox_root)
    manifest = _load_manifest_and_verify_sandbox(fs, lab_mode=lab_mode)
    all_files = sorted(manifest.get("files", {}).keys())
    non_canary = [f for f in all_files if not Path(f).name.startswith(".canary_")]
    text_files = [f for f in non_canary if Path(f).suffix.lower() in (".txt", ".csv", ".json")]

    state: dict[str, Any] = {
        "scenario_id": sid,
        "started_at": utc_now_iso(),
        "transformed": [],
        "renamed": [],
        "created_files": [],
    }
    seed_token = f"sim-{sid}-key"

    if sid == "S01":
        # Reversible keystream transform + rename across non-canary synthetic files
        targets = non_canary[:15]
        for rel in targets:
            orig = fs.read_bytes(rel)
            transformed = _xor_transform(orig, seed_token, rel)
            fs.write_bytes_atomic(rel, transformed)
            state["transformed"].append(
                {"rel_path": rel, "mode": "xor_keystream", "seed_token": seed_token}
            )
            dst = f"{rel}.locked"
            fs.rename_within_sandbox(rel, dst)
            state["renamed"].append({"src": rel, "dst": dst})
            if delay_s > 0:
                time.sleep(delay_s)

    elif sid == "S02":
        targets = non_canary[:8]
        for rel in targets:
            dst = f"{rel}.renamed"
            fs.rename_within_sandbox(rel, dst)
            state["renamed"].append({"src": rel, "dst": dst})
            if delay_s > 0:
                time.sleep(delay_s)

    elif sid == "S03":
        targets = text_files[:6]
        for rel in targets:
            orig = fs.read_bytes(rel)
            fs.write_bytes_atomic(rel, _xor_transform(orig, seed_token, rel))
            state["transformed"].append(
                {"rel_path": rel, "mode": "xor_keystream", "seed_token": seed_token}
            )
            if delay_s > 0:
                time.sleep(delay_s)

    elif sid == "S04":
        # Slow drip: default delay_s passed by caller (e.g. 20s in live eval)
        for rel in text_files[:3]:
            orig = fs.read_bytes(rel)
            fs.write_bytes_atomic(rel, _xor_transform(orig, seed_token, rel))
            state["transformed"].append(
                {"rel_path": rel, "mode": "xor_keystream", "seed_token": seed_token}
            )
            if delay_s > 0:
                time.sleep(delay_s)

    elif sid == "S06":
        # Benign marker process matching T1490 pattern string without executing vssadmin
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import time; marker='vssadmin delete shadows'; time.sleep(1.2)",
            ],
            cwd=str(fs.root),
            check=False,
        )
        for rel in non_canary[:9]:
            orig = fs.read_bytes(rel)
            fs.write_bytes_atomic(rel, _xor_transform(orig, seed_token, rel))
            state["transformed"].append(
                {"rel_path": rel, "mode": "xor_keystream", "seed_token": seed_token}
            )
            dst = f"{rel}.locked"
            fs.rename_within_sandbox(rel, dst)
            state["renamed"].append({"src": rel, "dst": dst})

    elif sid == "S08":
        # Benign formatter edit on up to 20 low-entropy text files (paced below 8/10s if needed)
        targets = text_files[:20]
        marker_line = "\n# formatted-ok\n"
        for rel in targets:
            orig = fs.read_bytes(rel)
            fs.write_bytes_atomic(rel, orig + marker_line.encode("utf-8"))
            state["transformed"].append(
                {"rel_path": rel, "mode": "append_line", "appended": marker_line}
            )
            if delay_s > 0:
                time.sleep(delay_s)

    elif sid == "S09":
        for i in range(1, 31):
            rel = f"operations/benign_copy_{i:02d}.txt"
            content = (
                f"Benign copied synthetic document #{i:02d}\n"
                "Routine onboarding archive copy inside CyberSentinelLab.\n"
            ).encode()
            fs.write_bytes_atomic(rel, content)
            state["created_files"].append(rel)

    elif sid == "S10":
        # Read-only drill check
        for rel in all_files[:5]:
            _ = sha256_bytes(fs.read_bytes(rel))

    _save_sim_state(fs, state)
    return {
        "scenario_id": sid,
        "transformed_count": len(state["transformed"]),
        "renamed_count": len(state["renamed"]),
        "created_count": len(state["created_files"]),
    }


def main() -> int:
    """CLI entrypoint for safe laboratory scenario simulation."""
    parser = argparse.ArgumentParser(description="CyberSentinel safe sandbox scenario simulator")
    parser.add_argument("--scenario", type=str, default=None, help="Scenario ID (e.g. S01)")
    parser.add_argument("--undo", action="store_true", help="Reverse last simulation")
    parser.add_argument("--delay-s", type=float, default=0.05, help="Delay between file ops")
    parser.add_argument(
        "--sandbox-root",
        type=Path,
        default=get_settings().cs_sandbox_root,
    )
    args = parser.parse_args()

    cfg = get_settings()
    env_lab = os.environ.get("LAB_MODE", "").strip().lower() == "true"
    lab_mode = cfg.lab_mode or env_lab

    try:
        if args.undo:
            res = undo_simulation(args.sandbox_root, lab_mode=lab_mode)
            print(json.dumps(res))
            return 0
        if not args.scenario:
            parser.error("Provide --scenario <ID> or --undo")
        res = run_scenario(
            args.scenario,
            args.sandbox_root,
            lab_mode=lab_mode,
            delay_s=args.delay_s,
        )
        print(json.dumps(res))
        return 0
    except (SandboxBoundaryError, SimulatorSafetyError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

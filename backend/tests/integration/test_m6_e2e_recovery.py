from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from lab.make_sandbox import generate_sandbox
from lab.simulate import run_scenario, undo_simulation
from sqlalchemy import text

from backend.app.core.hashing import sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import PROJECT_ROOT, Settings, get_settings


def _run_full_m6_e2e(
    tmp_path: Path, *, mode: str, real_settings: Settings | None
) -> dict[str, object]:
    sandbox_root = tmp_path / f"sandbox_m6_{mode}"
    data_dir = tmp_path / f"data_m6_{mode}"
    data_dir.mkdir(parents=True, exist_ok=True)
    generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    token = "m6-e2e-operator-token-1234"  # pragma: allowlist secret
    collector_secret = "m6-e2e-collector-secret-5678"  # pragma: allowlist secret
    ep_id = new_ulid()
    cfg = Settings(
        cs_env="dev",
        cs_data_dir=data_dir,
        cs_sandbox_root=sandbox_root,
        cs_bind_host="127.0.0.1",
        cs_port=port,
        cs_collector_secret=collector_secret,  # type: ignore[arg-type]
        llm_provider=real_settings.llm_provider if real_settings else "gemini",
        llm_model=real_settings.llm_model if real_settings else "gemini-3.5-flash-lite",
        gemini_api_key=real_settings.gemini_api_key if real_settings else None,
        heartbeat_interval_s=2,
        analysis_mode=mode,
        lab_mode=True,
    )

    from backend.app.main import create_app

    app = create_app(cfg, api_token_override=token, enable_watchdog=True)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    srv_thread = threading.Thread(target=srv.run, daemon=True)
    srv_thread.start()

    base_url = f"http://127.0.0.1:{port}"
    hdr = {"X-CS-Token": token}
    mhdr = {"X-CS-Token": token, "Origin": base_url}
    col_env = {
        **os.environ,
        "CS_DATA_DIR": str(data_dir),
        "CS_SANDBOX_ROOT": str(sandbox_root),
        "CS_BIND_HOST": "127.0.0.1",
        "CS_PORT": str(port),
        "CS_COLLECTOR_SECRET": collector_secret,
        "HEARTBEAT_INTERVAL_S": "2",
    }
    proc: subprocess.Popen[str] | None = None
    try:
        for _ in range(50):
            try:
                if httpx.get(f"{base_url}/api/v1/health", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "collector.main",
                "--endpoint-id",
                ep_id,
                "--sandbox-root",
                str(sandbox_root),
                "--api-url",
                base_url,
                "--heartbeat-interval",
                "2",
            ],
            cwd=str(PROJECT_ROOT),
            env=col_env,
            text=True,
        )

        scope_id = None
        for _ in range(50):
            r = httpx.get(f"{base_url}/api/v1/endpoints/{ep_id}", headers=hdr, timeout=2.0)
            if r.status_code == 200:
                scope_id = r.json()["scopes"][0]["id"]
                break
            time.sleep(0.2)
        assert scope_id is not None

        # 1. Scan baseline & create full verified pre-incident backup
        assert (
            httpx.post(
                f"{base_url}/api/v1/scopes/{scope_id}/baseline", headers=mhdr, timeout=5.0
            ).status_code
            == 200
        )
        b1 = httpx.post(
            f"{base_url}/api/v1/scopes/{scope_id}/backups", headers=mhdr, timeout=10.0
        ).json()
        snap1_id = b1["snapshot_id"]
        v1 = httpx.post(
            f"{base_url}/api/v1/snapshots/{snap1_id}/verify",
            headers=mhdr,
            json={"depth": "full"},
            timeout=10.0,
        ).json()
        assert v1["integrity_status"] == "full_ok"

        time.sleep(5.0)

        # 2-4. Execute S01 simulation -> collector detects -> investigation -> pending approval
        run_scenario("S01", sandbox_root, lab_mode=True, delay_s=0.05)

        inc_id = None
        detail = None
        for _ in range(200):
            incs = httpx.get(f"{base_url}/api/v1/incidents", headers=hdr, timeout=2.0).json()[
                "items"
            ]
            if len(incs) == 1 and incs[0]["status"] in ("awaiting_approval", "needs_human"):
                d = httpx.get(
                    f"{base_url}/api/v1/incidents/{incs[0]['id']}", headers=hdr, timeout=2.0
                ).json()
                cur_inv = d.get("current_investigation")
                if cur_inv and cur_inv["status"] != "running":
                    inc_id = incs[0]["id"]
                    detail = d
                    break
            time.sleep(0.5)

        assert inc_id is not None and detail is not None
        assert detail["incident"]["status"] == "awaiting_approval"

        # 5-6. Review pending approval via API and approve restore in_place
        apprs = httpx.get(
            f"{base_url}/api/v1/approvals?status=pending&kind=restore", headers=hdr, timeout=2.0
        ).json()
        assert apprs["total"] == 1
        appr_id = apprs["items"][0]["id"]
        appr_detail = httpx.get(
            f"{base_url}/api/v1/approvals/{appr_id}", headers=hdr, timeout=2.0
        ).json()
        assert appr_detail["approval"]["plan_hash_valid"] is True
        plan_hash = appr_detail["approval"]["plan_hash"]
        target_paths = [it["target_rel_path"] for it in appr_detail["plan"]["items"]]
        expected_hashes = {
            it["target_rel_path"]: it["expected_sha256"] for it in appr_detail["plan"]["items"]
        }
        assert len(target_paths) >= 8

        dec = httpx.post(
            f"{base_url}/api/v1/approvals/{appr_id}/decision",
            headers=mhdr,
            json={
                "decision": "approve",
                "plan_hash": plan_hash,
                "restore_mode": "in_place",
                "reason": "Verified pre-incident clean snapshot; approve restoration.",
            },
            timeout=5.0,
        )
        assert dec.status_code == 200
        assert dec.json()["status"] == "approved"

        # 7-9. Wait for resume_after_approval worker to restore, verify hashes & resolve
        resolved_detail = None
        for _ in range(100):
            d = httpx.get(f"{base_url}/api/v1/incidents/{inc_id}", headers=hdr, timeout=2.0).json()
            if d["incident"]["status"] in ("resolved", "needs_human"):
                resolved_detail = d
                break
            time.sleep(0.2)

        assert resolved_detail is not None
        assert resolved_detail["incident"]["status"] == "resolved"

        appr_after = httpx.get(
            f"{base_url}/api/v1/approvals/{appr_id}", headers=hdr, timeout=2.0
        ).json()
        assert appr_after["approval"]["status"] == "consumed"
        rest_summary = appr_after["restoration"]
        assert rest_summary is not None and rest_summary["status"] == "verified"

        rest_detail = httpx.get(
            f"{base_url}/api/v1/restorations/{rest_summary['id']}", headers=hdr, timeout=2.0
        ).json()
        assert len(rest_detail["files"]) == len(target_paths)
        assert all(f["status"] == "verified" for f in rest_detail["files"])
        assert all(f["actual_sha256"] == f["expected_sha256"] for f in rest_detail["files"])

        # Verify restored files on disk match expected backup SHA-256 & quarantined originals exist
        sfs = SandboxFS(sandbox_root)
        for rel_p, exp_sha in expected_hashes.items():
            assert sha256_bytes(sfs.read_bytes(rel_p)) == exp_sha
        q_dir = data_dir / rest_detail["preserved_rel_dir"]
        assert q_dir.is_dir()

        # Verify audit hash chain integrity & report existence
        audit_chk = httpx.get(f"{base_url}/api/v1/audit/verify", headers=hdr, timeout=2.0).json()
        assert audit_chk["ok"] is True

        app_state = app.state.cs
        with app_state.session_factory() as s:
            llm_tokens = s.execute(
                text(
                    "SELECT COALESCE(SUM(tokens_in), 0), COALESCE(SUM(tokens_out), 0) "
                    "FROM llm_calls"
                )
            ).first()
            return {
                "mode": mode,
                "analysis_mode": resolved_detail["incident"]["analysis_mode"],
                "incident_status": resolved_detail["incident"]["status"],
                "restoration_id": rest_summary["id"],
                "restored_count": len(rest_detail["files"]),
                "rto_s": rest_summary["rto_s"],
                "data_loss_window_s": rest_summary["data_loss_window_s"],
                "audit_checked": audit_chk["checked"],
                "tokens_in": int(llm_tokens[0] or 0),
                "tokens_out": int(llm_tokens[1] or 0),
            }
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        srv.should_exit = True
        srv_thread.join(timeout=5.0)
        undo_simulation(sandbox_root, lab_mode=True)


def test_m6_e2e_collector_approval_restore_and_verify(tmp_path: Path) -> None:
    """Offline CI E2E M6 recovery flow using live collector, simulator, approval API & restore."""
    metrics = _run_full_m6_e2e(tmp_path, mode="baseline", real_settings=None)
    assert metrics["incident_status"] == "resolved"
    assert int(metrics["restored_count"]) >= 8


@pytest.mark.live
def test_live_gemini_m6_complete_e2e_demo(tmp_path: Path) -> None:
    """Live Gemini M6 complete E2E demonstration measuring real AI + approval + restore RTO."""
    real = get_settings()
    if not real.gemini_configured:
        pytest.skip("GEMINI_API_KEY not configured in .env")
    metrics = _run_full_m6_e2e(tmp_path, mode="agent", real_settings=real)
    print("M6_LIVE_E2E_METRICS:", metrics)
    assert metrics["incident_status"] == "resolved"
    assert int(metrics["restored_count"]) >= 8
    assert int(metrics["tokens_in"]) > 0

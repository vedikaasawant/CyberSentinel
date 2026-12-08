from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn
from backend.app.core.ids import new_ulid
from backend.app.settings import PROJECT_ROOT, Settings
from lab.make_sandbox import generate_sandbox
from lab.simulate import run_scenario, undo_simulation

from collector.sender import BatchSender


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_collector_sender_spool_and_recovery_when_api_down(tmp_path: Path) -> None:
    """BatchSender buffers events when API is unavailable and flushes cleanly when restored."""
    api_up = False

    def handler(request: httpx.Request) -> httpx.Response:
        if not api_up:
            raise httpx.ConnectError("API down", request=request)
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "accepted": len(body["events"]),
                "duplicates": 0,
                "last_seq": body["events"][-1]["seq"],
            },
        )

    transport = httpx.MockTransport(handler)
    ep_id = new_ulid()
    state_file = tmp_path / "state.json"
    spool_file = tmp_path / "spool.jsonl"

    sender = BatchSender(
        endpoint_id=ep_id,
        api_url="http://127.0.0.1:8787",
        collector_secret="test-collector-secret-1234",  # pragma: allowlist secret
        hostname="laptop",
        sandbox_root=str(tmp_path),
        state_file=state_file,
        spool_file=spool_file,
        transport=transport,
    )
    sender.enqueue("heartbeat", {"status": "ok"})
    sender.enqueue("file_modify", {"rel_path": "a.txt"})
    ok, sent = sender.flush(max_retries=0)
    assert ok is False
    assert sent == 0
    assert sender.queued_count == 2

    # Simulate collector restart persisting and reloading spool
    sender.persist_spool()
    assert spool_file.is_file()

    api_up = True
    sender2 = BatchSender(
        endpoint_id=ep_id,
        api_url="http://127.0.0.1:8787",
        collector_secret="test-collector-secret-1234",  # pragma: allowlist secret
        hostname="laptop",
        sandbox_root=str(tmp_path),
        state_file=state_file,
        spool_file=spool_file,
        transport=transport,
    )
    assert sender2.queued_count == 2
    ok2, sent2 = sender2.flush(max_retries=0)
    assert ok2 is True
    assert sent2 == 2
    assert sender2.queued_count == 0


def test_live_collector_subprocess_detects_s01_and_heartbeat_gap(tmp_path: Path) -> None:
    """Real collector subprocess detects sandbox S01 activity (R1-R3) and kill gap (R7)."""
    sandbox_root = tmp_path / "sandbox"
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    port = _free_port()
    token = "e2e-operator-token-1234"  # pragma: allowlist secret
    collector_secret = "e2e-collector-hmac-secret-9876"  # pragma: allowlist secret
    ep_id = new_ulid()

    cfg = Settings(
        cs_env="dev",
        cs_data_dir=data_dir,
        cs_sandbox_root=sandbox_root,
        cs_bind_host="127.0.0.1",
        cs_port=port,
        cs_collector_secret=collector_secret,  # type: ignore[arg-type]
        heartbeat_interval_s=2,
        lab_mode=True,
    )

    from backend.app.main import create_app

    app = create_app(cfg, api_token_override=token, enable_watchdog=True)
    uv_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(uv_config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()

    base_url = f"http://127.0.0.1:{port}"
    headers = {"X-CS-Token": token}
    mut_headers = {"X-CS-Token": token, "Origin": base_url}

    collector_env = {
        **os.environ,
        "CS_DATA_DIR": str(data_dir),
        "CS_SANDBOX_ROOT": str(sandbox_root),
        "CS_BIND_HOST": "127.0.0.1",
        "CS_PORT": str(port),
        "CS_COLLECTOR_SECRET": collector_secret,
        "HEARTBEAT_INTERVAL_S": "2",
    }

    collector_proc: subprocess.Popen[str] | None = None
    try:
        # Wait for API server readiness
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{base_url}/api/v1/health", timeout=1.0)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)

        # Start real standalone collector subprocess
        collector_proc = subprocess.Popen(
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
            env=collector_env,
            text=True,
        )

        # Wait for collector heartbeat registration
        ep_detail = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            r = httpx.get(f"{base_url}/api/v1/endpoints/{ep_id}", headers=headers, timeout=2.0)
            if r.status_code == 200:
                ep_detail = r.json()
                break
            time.sleep(0.2)
        assert ep_detail is not None, "Collector did not register endpoint in time"
        scope_id = ep_detail["scopes"][0]["id"]

        # Build baseline so FIM hashes & entropies are stored
        b_resp = httpx.post(
            f"{base_url}/api/v1/scopes/{scope_id}/baseline",
            headers=mut_headers,
            timeout=5.0,
        )
        assert b_resp.status_code == 200
        assert b_resp.json()["scanned_count"] == 30

        # Execute real benign S01 file transformations inside sandbox
        run_scenario("S01", sandbox_root, lab_mode=True, delay_s=0.05)

        # Verify real collector + detector fire R1, R2, and R3 within 15s
        fired_rules: set[str] = set()
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            d_resp = httpx.get(f"{base_url}/api/v1/detections", headers=headers, timeout=2.0)
            assert d_resp.status_code == 200
            fired_rules = {item["rule_id"] for item in d_resp.json()["items"]}
            if {"R1", "R2", "R3"}.issubset(fired_rules):
                break
            time.sleep(0.3)
        assert {"R1", "R2", "R3"}.issubset(fired_rules), f"Observed rules: {fired_rules}"

        # Kill collector subprocess and verify R7 fires and endpoint goes offline within <=12s
        collector_proc.terminate()
        collector_proc.wait(timeout=5)
        collector_proc = None

        deadline = time.monotonic() + 12.0
        ep_after_kill = None
        while time.monotonic() < deadline:
            d_resp = httpx.get(
                f"{base_url}/api/v1/detections?rule_id=R7", headers=headers, timeout=2.0
            )
            ep_resp = httpx.get(
                f"{base_url}/api/v1/endpoints/{ep_id}", headers=headers, timeout=2.0
            )
            if (
                d_resp.status_code == 200
                and d_resp.json()["items"]
                and ep_resp.status_code == 200
                and ep_resp.json()["endpoint"]["status"] == "offline"
            ):
                fired_rules.add("R7")
                ep_after_kill = ep_resp.json()
                break
            time.sleep(0.3)
        assert "R7" in fired_rules, "Expected R7 heartbeat gap after killing collector"
        assert ep_after_kill is not None and ep_after_kill["endpoint"]["status"] == "offline"

        # Undo S01 losslessly
        undo_res = undo_simulation(sandbox_root, lab_mode=True)
        assert undo_res["hash_mismatches"] == []
    finally:
        if collector_proc is not None and collector_proc.poll() is None:
            collector_proc.terminate()
            collector_proc.wait(timeout=5)
        server.should_exit = True
        srv_thread.join(timeout=5)

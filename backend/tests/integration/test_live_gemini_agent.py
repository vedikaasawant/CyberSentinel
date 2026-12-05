from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import uvicorn
from lab.make_sandbox import generate_sandbox
from lab.simulate import run_scenario, undo_simulation
from sqlalchemy import text

from backend.app.agent.llm.gemini import list_available_gemini_models, probe_gemini_smoke
from backend.app.agent.runtime import run_agent_investigation
from backend.app.backup.store import BackupStore
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.ingest.service import IngestBatchRequest, ingest_batch
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import PROJECT_ROOT, Settings, get_settings


def _get_live_gemini_base() -> Settings:
    real = get_settings()
    if not real.gemini_configured:
        pytest.skip("GEMINI_API_KEY not configured in .env; skipping live Gemini tests.")
    return real


@pytest.mark.live
def test_live_gemini_smoke_and_models_list() -> None:
    """Verify real authenticated models.list() and minimal Gemini smoke prompt."""
    live = _get_live_gemini_base()
    models = list_available_gemini_models(live)
    assert len(models) > 0
    smoke = probe_gemini_smoke(live)
    assert smoke["ok"] is True
    assert smoke["input_tokens"] > 0
    assert smoke["output_tokens"] > 0
    assert "AIza" not in str(smoke)


@pytest.mark.live
def test_live_gemini_e2e_collector_s01_and_s08_benign_cases(tmp_path: Path) -> None:
    """Execute genuine live Gemini agent across real S01 collector attack & S08 benign case."""
    real = _get_live_gemini_base()

    # --- CASE 1: Live Collector + S01 Ransomware Simulator -> Live Gemini Worker ---
    sandbox_root = tmp_path / "sandbox_s01"
    data_dir = tmp_path / "data_s01"
    data_dir.mkdir(parents=True, exist_ok=True)
    generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    token = "m5-live-operator-token-1234"  # pragma: allowlist secret
    collector_secret = "m5-live-collector-secret-5678"  # pragma: allowlist secret
    ep_id = new_ulid()
    cfg = Settings(
        cs_env="dev",
        cs_data_dir=data_dir,
        cs_sandbox_root=sandbox_root,
        cs_bind_host="127.0.0.1",
        cs_port=port,
        cs_collector_secret=collector_secret,  # type: ignore[arg-type]
        llm_provider=real.llm_provider,
        llm_model=real.llm_model,
        gemini_api_key=real.gemini_api_key,
        heartbeat_interval_s=2,
        analysis_mode="agent",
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
        run_scenario("S01", sandbox_root, lab_mode=True, delay_s=0.05)

        inc_id = None
        final_inc = None
        detail = None
        for _ in range(200):
            incs = httpx.get(f"{base_url}/api/v1/incidents", headers=hdr, timeout=2.0).json()[
                "items"
            ]
            if len(incs) == 1 and incs[0]["status"] in (
                "awaiting_approval",
                "needs_human",
                "resolved",
                "closed_benign",
            ):
                d = httpx.get(
                    f"{base_url}/api/v1/incidents/{incs[0]['id']}", headers=hdr, timeout=2.0
                ).json()
                cur_inv = d.get("current_investigation")
                if cur_inv and cur_inv["status"] != "running":
                    inc_id = incs[0]["id"]
                    final_inc = d["incident"]
                    detail = d
                    break
            time.sleep(0.5)

        assert inc_id is not None and final_inc is not None and detail is not None
        assert final_inc["status"] == "awaiting_approval", final_inc
        assert final_inc["analysis_mode"] == "agent", final_inc
        assert final_inc["final_severity"] in ("high", "critical")

        inv = detail["current_investigation"]
        assert inv is not None and inv["status"] == "completed", inv
        inv_id = inv["id"]
        steps_res = httpx.get(
            f"{base_url}/api/v1/investigations/{inv_id}/steps", headers=hdr, timeout=2.0
        ).json()
        tool_names = [st["tool_name"] for st in steps_res["items"]]
        assert len(set(tool_names)) >= 6
        assert "propose_recovery" in tool_names
        assert "finalize_incident" in tool_names
        assert "execute_approved_action" not in tool_names

        assert detail["recommendation_summary"] is not None
        assert detail["recommendation_summary"]["status"] == "proposed"
        # Confirm zero restore execution happened during investigation & artifacts exist in DB
        app_state = app.state.cs
        with app_state.session_factory() as s:
            restore_jobs = s.execute(text("SELECT COUNT(*) FROM restoration_jobs")).scalar()
            pending_apprs = s.execute(
                text(
                    "SELECT COUNT(*) FROM approval_requests "
                    "WHERE incident_id = :iid AND status = 'pending'"
                ),
                {"iid": inc_id},
            ).scalar()
            rep_cnt = s.execute(
                text("SELECT COUNT(*) FROM reports WHERE incident_id = :iid"),
                {"iid": inc_id},
            ).scalar()
            pos_cnt = s.execute(
                text("SELECT COUNT(*) FROM awareness_posters WHERE incident_id = :iid"),
                {"iid": inc_id},
            ).scalar()
            llm_row = s.execute(
                text(
                    "SELECT SUM(tokens_in), SUM(tokens_out), COUNT(*) "
                    "FROM llm_calls WHERE investigation_id = :iid"
                ),
                {"iid": inv_id},
            ).first()
            assert int(restore_jobs or 0) == 0
            assert int(pending_apprs or 0) == 1
            assert int(rep_cnt or 0) >= 1
            assert int(pos_cnt or 0) >= 1
            assert int(llm_row[0] or 0) > 0 and int(llm_row[1] or 0) > 0
            assert "AIza" not in str(detail)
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

    # --- CASE 2: Live Gemini S08 Benign Bulk Formatter (zero recovery needed) ---
    s08_root = tmp_path / "sandbox_s08"
    s08_data = tmp_path / "data_s08"
    s08_data.mkdir(parents=True, exist_ok=True)
    generate_sandbox(s08_root, seed=42, init_sentinel=True)
    s08_cfg = Settings(
        cs_env="dev",
        cs_data_dir=s08_data,
        cs_sandbox_root=s08_root,
        cs_bind_host="127.0.0.1",
        cs_port=8787,
        cs_collector_secret=collector_secret,  # type: ignore[arg-type]
        llm_provider=real.llm_provider,
        llm_model=real.llm_model,
        gemini_api_key=real.gemini_api_key,
        analysis_mode="agent",
    )
    initialize_database(s08_cfg)
    engine2 = create_db_engine(s08_cfg.db_path)
    store2 = BackupStore(s08_cfg.resolved_data_dir / "backup_repo")
    try:
        fac2 = create_session_factory(engine2)
        t0 = datetime.now(UTC) - timedelta(minutes=3)
        ep2 = new_ulid()
        with db_transaction(fac2) as s:
            ingest_batch(
                s,
                req=IngestBatchRequest(
                    endpoint_id=ep2,
                    batch_seq=1,
                    hostname="s08-live-host",
                    sandbox_root=str(s08_root),
                    events=[
                        {
                            "seq": 1,
                            "ts": format_utc_iso(t0),
                            "type": "heartbeat",
                            "payload": {"status": "ok"},
                        }
                    ],
                ),
                settings=s08_cfg,
            )
            sc2 = str(
                s.execute(
                    text("SELECT id FROM protected_scopes WHERE endpoint_id = :ep"), {"ep": ep2}
                ).scalar()
            )
            scan_scope_baseline(s, scope_id=sc2, fs=SandboxFS(s08_root))
            frows = s.execute(
                text(
                    "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                    "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' "
                    "ORDER BY rel_path LIMIT 15"
                ),
                {"sc": sc2},
            ).fetchall()
            benign_evs = [
                {
                    "seq": idx + 2,
                    "ts": format_utc_iso(t0 + timedelta(seconds=10, milliseconds=idx * 40)),
                    "type": "file_modify",
                    "payload": {
                        "rel_path": str(r[1]),
                        "sha256_before": str(r[2]),
                        "sha256": f"b0{idx:062x}",
                        "entropy_before": float(r[3]),
                        "entropy_after": min(7.9, float(r[3]) + 0.05),
                        "process_name": "office_formatter.exe",
                        "command_line_excerpt": "format-docs --normalize-headers",
                        "ftype": "txt",
                    },
                }
                for idx, r in enumerate(frows)
            ]
            out2 = ingest_batch(
                s,
                req=IngestBatchRequest(endpoint_id=ep2, batch_seq=2, events=benign_evs),
                settings=s08_cfg,
            )
            inc2_id = str(out2.detections[0].incident_id)

        outcome2 = run_agent_investigation(
            fac2,
            store2,
            incident_id=inc2_id,
            settings=s08_cfg,
            retry_backoff_s=(1.0, 2.0),
        )
        assert outcome2.status == "completed"
        assert outcome2.analysis_mode == "agent"
        assert outcome2.classification == "benign_bulk_change"
        assert outcome2.incident_status == "closed_benign"
        assert outcome2.approval_id is None
        assert outcome2.tokens_in > 0 and outcome2.tokens_out > 0
    finally:
        engine2.dispose()

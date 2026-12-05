from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import uvicorn
from fastapi.testclient import TestClient
from lab.make_sandbox import generate_sandbox
from lab.simulate import run_scenario, undo_simulation
from sqlalchemy import text

from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.session import db_transaction
from backend.app.settings import PROJECT_ROOT, Settings


def test_incidents_api_auth_validation_pagination_sse_and_no_open_restore(
    client: TestClient,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Verify incident/evidence/timeline/investigation APIs, auth, SSE, and restore safety."""
    # 1. Auth & Origin enforcement
    assert client.get("/api/v1/incidents").status_code == 401
    fake_iid = new_ulid()
    assert (
        client.post(
            f"/api/v1/incidents/{fake_iid}/close",
            headers=auth_headers,  # missing Origin
            json={"reason": "closed_benign", "note": "test"},
        ).status_code
        == 403
    )
    # 2. Confirm unrestricted restore execution endpoints are NOT exposed in M4
    assert client.post("/api/v1/restore", headers=mutating_headers, json={}).status_code in (
        404,
        405,
    )

    # 3. Seed an open incident and test GET/POST/pagination/validation
    app_state = client.app.state.cs
    ep_id = new_ulid()
    sc_id = new_ulid()
    inc_id = new_ulid()
    now = format_utc_iso(datetime(2026, 12, 5, 14, 0, 0, tzinfo=UTC))
    with db_transaction(app_state.session_factory) as session:
        session.execute(
            text(
                """
                INSERT INTO endpoints (
                  id, hostname, sandbox_root, status, heartbeat_interval_s,
                  last_heartbeat_at, last_seq, created_at
                )
                VALUES (:id, 'api-host', 'C:/CyberSentinelLab/sandbox', 'online', 5, :ts, 0, :ts)
                """
            ),
            {"id": ep_id, "ts": now},
        )
        session.execute(
            text(
                "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
                "VALUES (:sid, :ep, '.', 'Sandbox')"
            ),
            {"sid": sc_id, "ep": ep_id},
        )
        session.execute(
            text(
                """
                INSERT INTO incidents (
                  id, endpoint_id, scope_id, title, category, status,
                  rule_severity, final_severity, dedupe_key, first_suspicious_at,
                  last_event_at, detected_at, created_at
                )
                VALUES (
                  :id, :ep, :sc, 'API Incident', 'ransomware_like', 'new',
                  'high', 'high', :dk, :ts, :ts, :ts, :ts
                )
                """
            ),
            {"id": inc_id, "ep": ep_id, "sc": sc_id, "dk": new_ulid(), "ts": now},
        )

    assert (
        client.get(
            "/api/v1/incidents?severity=high&sort=detected_at_desc", headers=auth_headers
        ).status_code
        == 200
    )
    assert client.get("/api/v1/incidents/not-a-ulid", headers=auth_headers).status_code == 422
    assert client.get(f"/api/v1/incidents/{new_ulid()}", headers=auth_headers).status_code == 404

    detail = client.get(f"/api/v1/incidents/{inc_id}", headers=auth_headers).json()
    assert detail["incident"]["id"] == inc_id

    # Invalid mode rejected cleanly (422); valid mode='agent' & 'baseline' accepted
    bad_reinv = client.post(
        f"/api/v1/incidents/{inc_id}/reinvestigate",
        headers=mutating_headers,
        json={"mode": "invalid_mode"},
    )
    assert bad_reinv.status_code == 422

    # Valid agent reinvestigate -> enqueues job -> returns 409 on duplicate concurrent request
    ok_reinv = client.post(
        f"/api/v1/incidents/{inc_id}/reinvestigate",
        headers=mutating_headers,
        json={"mode": "agent"},
    )
    assert ok_reinv.status_code == 200
    assert ok_reinv.json()["status"] == "queued"

    dup_reinv = client.post(
        f"/api/v1/incidents/{inc_id}/reinvestigate",
        headers=mutating_headers,
        json={"mode": "baseline"},
    )
    assert dup_reinv.status_code == 409

    # Check agent queue status
    ag_st = client.get("/api/v1/agent/status", headers=auth_headers).json()
    assert ag_st["queue"]["queued"] >= 1

    # Close incident & confirm repeated close returns 409
    close_resp = client.post(
        f"/api/v1/incidents/{inc_id}/close",
        headers=mutating_headers,
        json={"reason": "closed_benign", "note": "Verified operator test closure"},
    )
    assert close_resp.status_code == 200
    assert close_resp.json()["status"] == "closed_benign"
    assert (
        client.post(
            f"/api/v1/incidents/{inc_id}/close",
            headers=mutating_headers,
            json={"reason": "resolved", "note": "second attempt"},
        ).status_code
        == 409
    )

    # Confirm SSE events emitted
    events = app_state.sse_hub.replay_since(0)
    ev_types = {e.event for e in events}
    assert {"agent.job", "incident.updated", "audit.appended"}.issubset(ev_types)


def test_live_end_to_end_m4_collector_incident_evidence_and_baseline_demo(
    tmp_path: Path,
) -> None:
    """Real E2E M4 demo: sandbox -> backup -> collector+S01 -> 1 inc -> baseline -> approval."""
    sandbox_root = tmp_path / "sandbox"
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    token = "m4-e2e-operator-token-1234"  # pragma: allowlist secret
    collector_secret = "m4-e2e-collector-secret-5678"  # pragma: allowlist secret
    ep_id = new_ulid()
    cfg = Settings(
        cs_env="dev",
        cs_data_dir=data_dir,
        cs_sandbox_root=sandbox_root,
        cs_bind_host="127.0.0.1",
        cs_port=port,
        cs_collector_secret=collector_secret,  # type: ignore[arg-type]
        heartbeat_interval_s=2,
        analysis_mode="baseline",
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

        # A-B. Baseline scan + verified Snapshot 1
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

        # Wait past 2 * heartbeat_interval_s (4s) + safety margin so Snapshot 1 cleanly passes T
        time.sleep(5.0)

        # C-E. Execute S01 via real collector -> R1, R2, R3 fire -> ONE correlated incident
        run_scenario("S01", sandbox_root, lab_mode=True, delay_s=0.05)

        inc_id = None
        final_inc = None
        for _ in range(80):
            incs = httpx.get(f"{base_url}/api/v1/incidents", headers=hdr, timeout=2.0).json()[
                "items"
            ]
            if len(incs) == 1 and incs[0]["status"] == "awaiting_approval":
                inc_id = incs[0]["id"]
                final_inc = incs[0]
                break
            time.sleep(0.3)

        assert inc_id is not None and final_inc is not None
        assert final_inc["analysis_mode"] == "baseline"

        # Confirm NO duplicate incidents even across multiple detections (R1, R2, R3)
        all_incs = httpx.get(f"{base_url}/api/v1/incidents", headers=hdr, timeout=2.0).json()[
            "items"
        ]
        assert len(all_incs) == 1

        detail = httpx.get(f"{base_url}/api/v1/incidents/{inc_id}", headers=hdr, timeout=2.0).json()
        det_rules = {d["rule_id"] for d in detail["detections"]}
        assert {"R1", "R2", "R3"}.issubset(det_rules)

        # Confirm affected files distinguishes directly affected (15) from untouched (0) & sim_state
        aff = httpx.get(
            f"{base_url}/api/v1/incidents/{inc_id}/affected-files", headers=hdr, timeout=2.0
        ).json()
        assert aff["counts"]["directly_affected"] == 15

        # Confirm evidence, timeline, recommendation, pending approval & factual report
        ev = httpx.get(
            f"{base_url}/api/v1/incidents/{inc_id}/evidence", headers=hdr, timeout=2.0
        ).json()["items"]
        assert {e["kind"] for e in ev} >= {
            "file_change",
            "heartbeat_gap",
            "backup_state",
            "context_signals",
            "finding",
        }

        tl = httpx.get(
            f"{base_url}/api/v1/incidents/{inc_id}/timeline", headers=hdr, timeout=2.0
        ).json()["items"]
        assert len(tl) >= 10
        assert [e["ts"] for e in tl] == sorted(e["ts"] for e in tl)

        rec = httpx.get(
            f"{base_url}/api/v1/incidents/{inc_id}/recommendation", headers=hdr, timeout=2.0
        ).json()
        assert rec["recommendation"] is not None
        assert rec["recommendation"]["overall_confidence"] == "high"
        assert len(rec["items"]) == 15
        assert all(it["snapshot_id"] == snap1_id for it in rec["items"])
        assert len(rec["uncertainties"]) >= 5

        reps = httpx.get(
            f"{base_url}/api/v1/incidents/{inc_id}/reports", headers=hdr, timeout=2.0
        ).json()["items"]
        assert len(reps) == 1
        assert len(reps[0]["facts_sha256"]) == 64

        undo_res = undo_simulation(sandbox_root, lab_mode=True)
        assert undo_res["hash_mismatches"] == []
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        srv.should_exit = True
        srv_thread.join(timeout=5)

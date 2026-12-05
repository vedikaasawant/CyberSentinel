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
from lab.simulate import run_scenario
from sqlalchemy import text

from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.restore import (
    RestoreAuthorizationError,
    build_canonical_restore_plan,
    execute_authorized_restore,
)
from backend.app.backup.scoring import assess_snapshot
from backend.app.backup.store import BackupStore
from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso, utc_now_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import PROJECT_ROOT, Settings


def _seed_incident_and_approval(
    session,  # type: ignore[no-untyped-def]
    *,
    ep_id: str,
    scope_id: str,
    snapshot_id: str,
    sandbox_root: Path,
    rel_paths: list[str],
    status: str = "approved",
    restore_mode: str = "in_place",
    expires_offset_min: int = 30,
) -> tuple[str, str, list[dict[str, object]]]:
    inc_id = new_ulid()
    now = utc_now_iso()
    session.execute(
        text(
            """
            INSERT INTO incidents (
              id, endpoint_id, scope_id, title, category, status, rule_severity,
              dedupe_key, detected_at, created_at
            )
            VALUES (
              :id, :ep, :sc, 'M3 Test Incident', 'ransomware_like', 'awaiting_approval',
              'high', :dk, :now, :now
            )
            """
        ),
        {"id": inc_id, "ep": ep_id, "sc": scope_id, "dk": new_ulid(), "now": now},
    )
    items: list[dict[str, object]] = []
    for rel in rel_paths:
        row = session.execute(
            text(
                """
                SELECT file_id, sha256, object_rel_path
                FROM backup_manifest_files
                WHERE snapshot_id = :sid AND rel_path = :rel
                """
            ),
            {"sid": snapshot_id, "rel": rel},
        ).first()
        assert row is not None
        items.append(
            {
                "file_id": str(row[0]),
                "snapshot_id": snapshot_id,
                "expected_sha256": str(row[1]),
                "target_rel_path": rel,
                "object_rel_path": str(row[2]),
            }
        )

    plan, plan_hash = build_canonical_restore_plan(
        incident_id=inc_id,
        sandbox_root=str(sandbox_root),
        items=items,
    )
    appr_id = new_ulid()
    exp = format_utc_iso(datetime.now(UTC) + timedelta(minutes=expires_offset_min))
    session.execute(
        text(
            """
            INSERT INTO approval_requests (
              id, kind, incident_id, subject_id, plan_json, plan_hash, status,
              requested_by, restore_mode, decided_by, decided_at, decision_reason,
              expires_at, created_at
            )
            VALUES (
              :id, 'restore', :inc, :subj, :pj, :ph, :st,
              'baseline', :mode, 'operator', :now, 'approved for restore',
              :exp, :now
            )
            """
        ),
        {
            "id": appr_id,
            "inc": inc_id,
            "subj": new_ulid(),
            "pj": canonical_json(plan),
            "ph": plan_hash,
            "st": status,
            "mode": restore_mode,
            "now": now,
            "exp": exp,
        },
    )
    return inc_id, appr_id, items


def test_selective_restore_auth_guards_preservation_side_by_side_and_interruption(
    test_settings: Settings,
) -> None:
    """Verify approval guards, quarantine preservation, side-by-side, and S14 interruption."""
    manifest = generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
        bkp = LocalBackupEngine(factory, store)
        quarantine_root = test_settings.resolved_data_dir / "quarantine"

        ep_id = new_ulid()
        scope_id = new_ulid()
        now = utc_now_iso()
        with db_transaction(factory) as session:
            session.execute(
                text(
                    "INSERT INTO endpoints (id, hostname, sandbox_root, status, created_at) "
                    "VALUES (:eid, 'laptop', :sb, 'online', :now)"
                ),
                {"eid": ep_id, "sb": str(test_settings.cs_sandbox_root), "now": now},
            )
            session.execute(
                text(
                    "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
                    "VALUES (:sid, :eid, '.', 'Sandbox')"
                ),
                {"sid": scope_id, "eid": ep_id},
            )

        snap = bkp.create_backup(scope_id)
        assert snap.status == "success"
        targets = ["it/patch_cadence.txt", "hr/onboarding_guide.txt", "finance/q1_ledger.csv"]

        # Modify sandbox files so we can verify quarantine preserves modified versions
        fs = SandboxFS(test_settings.cs_sandbox_root)
        for rel in targets:
            fs.write_bytes_atomic(rel, b"CORRUPTED_BEFORE_RESTORE")

        # 1. Unauthorized approval statuses rejected
        with db_transaction(factory) as session:
            _, pending_id, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=targets,
                status="pending",
            )
            _, expired_id, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=targets,
                status="approved",
                expires_offset_min=-5,
            )
            _, bad_hash_id, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=targets,
            )
            session.execute(
                text("UPDATE approval_requests SET plan_hash = 'forged' WHERE id = :id"),
                {"id": bad_hash_id},
            )

        with pytest.raises(RestoreAuthorizationError):
            execute_authorized_restore(
                factory, store, approval_id="missing-id", quarantine_root=quarantine_root
            )
        with pytest.raises(RestoreAuthorizationError):
            execute_authorized_restore(
                factory, store, approval_id=pending_id, quarantine_root=quarantine_root
            )
        with pytest.raises(RestoreAuthorizationError):
            execute_authorized_restore(
                factory, store, approval_id=expired_id, quarantine_root=quarantine_root
            )
        with pytest.raises(RestoreAuthorizationError):
            execute_authorized_restore(
                factory, store, approval_id=bad_hash_id, quarantine_root=quarantine_root
            )
        # Sandbox files must remain untouched by rejected attempts
        assert fs.read_bytes(targets[0]) == b"CORRUPTED_BEFORE_RESTORE"

        # 2. Side-by-side mode leaves targets intact and writes restored_<id>/
        with db_transaction(factory) as session:
            _, sbs_appr, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=targets,
                restore_mode="side_by_side",
            )
        sbs_res = execute_authorized_restore(
            factory, store, approval_id=sbs_appr, quarantine_root=quarantine_root
        )
        assert sbs_res.status == "verified"
        assert fs.read_bytes(targets[0]) == b"CORRUPTED_BEFORE_RESTORE"
        assert (
            sha256_bytes(fs.read_bytes(f"restored_{sbs_res.restoration_id}/{targets[0]}"))
            == manifest["files"][targets[0]]["sha256"]
        )
        # Second execution of same approval fails (consumed)
        with pytest.raises(RestoreAuthorizationError):
            execute_authorized_restore(
                factory, store, approval_id=sbs_appr, quarantine_root=quarantine_root
            )

        # 3. Interrupted restore (S14): file 1 verified, file 2 failed, file 3 skipped
        with db_transaction(factory) as session:
            _, part_appr, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=targets,
                restore_mode="in_place",
            )
        part_res = execute_authorized_restore(
            factory,
            store,
            approval_id=part_appr,
            quarantine_root=quarantine_root,
            simulate_fail_after_files=1,
        )
        assert part_res.status == "partial"
        assert [f.status for f in part_res.files] == ["verified", "failed", "skipped"]
        assert (quarantine_root / part_res.restoration_id / targets[0]).is_file()
        assert (quarantine_root / part_res.restoration_id / targets[1]).read_bytes() == (
            b"CORRUPTED_BEFORE_RESTORE"
        )

        # 4. Unsafe path in plan refused by SandboxFS
        with db_transaction(factory) as session:
            _, evil_appr, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap.snapshot_id,
                sandbox_root=test_settings.cs_sandbox_root,
                rel_paths=[targets[0]],
            )
            bad_plan = {
                "incident_id": new_ulid(),
                "sandbox_root": str(test_settings.cs_sandbox_root),
                "items": [
                    {
                        "file_id": new_ulid(),
                        "snapshot_id": snap.snapshot_id,
                        "expected_sha256": "0" * 64,
                        "target_rel_path": "../escape.txt",
                        "object_rel_path": "objects/00/00",
                    }
                ],
            }
            from backend.app.core.hashing import canonical_sha256

            session.execute(
                text(
                    "UPDATE approval_requests SET plan_json = :pj, plan_hash = :ph WHERE id = :id"
                ),
                {
                    "pj": canonical_json(bad_plan),
                    "ph": canonical_sha256(bad_plan),
                    "id": evil_appr,
                },
            )
        evil_res = execute_authorized_restore(
            factory, store, approval_id=evil_appr, quarantine_root=quarantine_root
        )
        assert evil_res.status == "failed"
    finally:
        engine.dispose()


def test_end_to_end_synthetic_backup_detect_score_and_restore_demo(tmp_path: Path) -> None:
    """Live M3 demo: synthetic files -> backup -> collector+S01 -> score -> restore."""
    sandbox_root = tmp_path / "sandbox"
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    manifest = generate_sandbox(sandbox_root, seed=42, init_sentinel=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    token = "m3-demo-operator-token-1234"  # pragma: allowlist secret
    collector_secret = "m3-demo-collector-secret-5678"  # pragma: allowlist secret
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

        # B. Create and full-verify healthy Snapshot 1
        b1 = httpx.post(
            f"{base_url}/api/v1/scopes/{scope_id}/backups", headers=mhdr, timeout=10.0
        ).json()
        assert b1["status"] == "success"
        snap1_id = b1["snapshot_id"]
        v1 = httpx.post(
            f"{base_url}/api/v1/snapshots/{snap1_id}/verify",
            headers=mhdr,
            json={"depth": "full"},
            timeout=10.0,
        ).json()
        assert v1["integrity_status"] == "full_ok"

        # Wait past 2*heartbeat_interval_s (4s) so Snapshot 1 cleanly precedes attack window
        time.sleep(4.5)

        # C-D. Run benign S01 and capture genuine R1, R2, R3 detections via collector
        first_susp_ts = utc_now_iso()
        run_scenario("S01", sandbox_root, lab_mode=True, delay_s=0.05)

        fired: set[str] = set()
        for _ in range(50):
            dets = httpx.get(f"{base_url}/api/v1/detections", headers=hdr, timeout=2.0).json()[
                "items"
            ]
            fired = {d["rule_id"] for d in dets}
            if {"R1", "R2", "R3"}.issubset(fired):
                break
            time.sleep(0.3)
        assert {"R1", "R2", "R3"}.issubset(fired)

        # E. Take post-incident Snapshot 2 (compromised files!)
        b2 = httpx.post(
            f"{base_url}/api/v1/scopes/{scope_id}/backups", headers=mhdr, timeout=10.0
        ).json()
        snap2_id = b2["snapshot_id"]

        # F. Assess Snapshot 1 and Snapshot 2 using 7-signal scorer
        factory = app.state.cs.session_factory
        store = app.state.cs.backup_store
        with factory() as session:
            a1 = assess_snapshot(session, snapshot_id=snap1_id, first_suspicious_at=first_susp_ts)
            a2 = assess_snapshot(session, snapshot_id=snap2_id, first_suspicious_at=first_susp_ts)

        assert all(x.verdict == "verified_structural" for x in a1.per_file)
        assert all(x.verdict == "suspect" for x in a2.per_file)

        # G. Restore 3 affected files from verified Snapshot 1 via authorized approval
        restore_targets = [
            "it/patch_cadence.txt",
            "finance/q1_ledger.csv",
            "hr/onboarding_guide.txt",
        ]
        fs = SandboxFS(sandbox_root)
        # Write a corrupted copy at one target path to confirm quarantine preserves pre-restore file
        fs.write_bytes_atomic(restore_targets[0], b"PRE_RESTORE_MODIFIED_COPY")

        with db_transaction(factory) as session:
            _, appr_id, _ = _seed_incident_and_approval(
                session,
                ep_id=ep_id,
                scope_id=scope_id,
                snapshot_id=snap1_id,
                sandbox_root=sandbox_root,
                rel_paths=restore_targets,
                restore_mode="in_place",
            )

        rest_res = execute_authorized_restore(
            factory,
            store,
            approval_id=appr_id,
            quarantine_root=data_dir / "quarantine",
            first_suspicious_at=first_susp_ts,
        )
        # H-J. Verify exact hashes, pre-restore preservation, and measured RTO / data-loss window
        assert rest_res.status == "verified"
        assert rest_res.rto_s is not None and rest_res.rto_s >= 0.0
        assert rest_res.data_loss_window_s is not None and rest_res.data_loss_window_s >= 4.0
        for fr in rest_res.files:
            assert fr.status == "verified"
            expected = manifest["files"][fr.target_rel_path]["sha256"]
            assert fr.actual_sha256 == expected
            assert sha256_bytes(fs.read_bytes(fr.target_rel_path)) == expected
        assert (
            data_dir / "quarantine" / rest_res.restoration_id / restore_targets[0]
        ).read_bytes() == b"PRE_RESTORE_MODIFIED_COPY"
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        srv.should_exit = True
        srv_thread.join(timeout=5)

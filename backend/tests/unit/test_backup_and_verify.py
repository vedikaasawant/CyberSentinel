from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from lab.make_sandbox import generate_sandbox
from sqlalchemy import text

from backend.app.backup.engine import (
    BackupConflictError,
    LocalBackupEngine,
    recover_interrupted_backups,
)
from backend.app.backup.store import BackupCorruptionError, BackupStore
from backend.app.backup.verify import FULL_VERIFY_MAX_FILES, verify_snapshot
from backend.app.core.ids import new_ulid
from backend.app.core.time import utc_now_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def _setup_scope(session, sandbox_root: Path) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    ep_id = new_ulid()
    scope_id = new_ulid()
    now = utc_now_iso()
    session.execute(
        text(
            """
            INSERT INTO endpoints (
              id, hostname, sandbox_root, status, last_heartbeat_at, created_at
            )
            VALUES (:eid, 'laptop', :sb, 'online', :now, :now)
            """
        ),
        {"eid": ep_id, "sb": str(sandbox_root), "now": now},
    )
    session.execute(
        text(
            "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
            "VALUES (:sid, :eid, '.', 'Sandbox Root')"
        ),
        {"sid": scope_id, "eid": ep_id},
    )
    return ep_id, scope_id


def test_backup_dedup_three_snapshots_and_no_silent_overwrite(test_settings: Settings) -> None:
    """Three snapshots deduplicate unchanged objects and detect corrupted objects on put."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
        bkp = LocalBackupEngine(factory, store)

        with db_transaction(factory) as session:
            _, scope_id = _setup_scope(session, test_settings.cs_sandbox_root)

        r1 = bkp.create_backup(scope_id, trigger="manual")
        assert r1.status == "success"
        assert r1.file_count == 30
        assert r1.new_objects == 30
        assert r1.deduplicated_objects == 0

        # Second identical snapshot deduplicates 100%
        r2 = bkp.create_backup(scope_id, trigger="scheduled")
        assert r2.status == "success"
        assert r2.new_objects == 0
        assert r2.deduplicated_objects == 30

        # Modify 2 files -> 2 new objects, 28 deduplicated
        fs = SandboxFS(test_settings.cs_sandbox_root)
        fs.write_bytes_atomic("it/patch_cadence.txt", b"updated cadence v2\n")
        fs.write_bytes_atomic("hr/onboarding_guide.txt", b"updated onboarding v2\n")

        r3 = bkp.create_backup(scope_id, trigger="manual")
        assert r3.status == "success"
        assert r3.new_objects == 2
        assert r3.deduplicated_objects == 28

        # Corrupt an object on disk -> BackupStore refuses to overwrite silently
        orig_bytes = fs.read_bytes("it/patch_cadence.txt")
        from backend.app.core.hashing import sha256_bytes

        digest = sha256_bytes(orig_bytes)
        obj_file = store.resolve_repo_path(f"objects/{digest[:2]}/{digest}")
        raw = bytearray(obj_file.read_bytes())
        raw[0] ^= 0xFF
        obj_file.write_bytes(bytes(raw))

        with pytest.raises(BackupCorruptionError):
            store.put_object(orig_bytes)
    finally:
        engine.dispose()


def test_verification_tiers_catch_corruption_and_manifest_tamper(
    test_settings: Settings,
) -> None:
    """S11: flipped byte caught by full and seeded sampled, missed by metadata; triggers R6."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
        bkp = LocalBackupEngine(factory, store)

        with db_transaction(factory) as session:
            _, scope_id = _setup_scope(session, test_settings.cs_sandbox_root)

        res = bkp.create_backup(scope_id, trigger="manual")
        assert res.status == "success"

        with db_transaction(factory) as session:
            v_meta = verify_snapshot(session, store, snapshot_id=res.snapshot_id, depth="metadata")
            v_samp = verify_snapshot(
                session, store, snapshot_id=res.snapshot_id, depth="sampled", sample_seed=42
            )
            v_full = verify_snapshot(session, store, snapshot_id=res.snapshot_id, depth="full")
            assert v_meta.integrity_status == "metadata_ok"
            assert v_samp.integrity_status == "sampled_ok"
            assert v_full.integrity_status == "full_ok"

        # Flip 1 byte in an object selected by sample_seed=42
        with factory() as session:
            rows = session.execute(
                text(
                    "SELECT object_rel_path FROM backup_manifest_files "
                    "WHERE snapshot_id = :sid ORDER BY rel_path ASC"
                ),
                {"sid": res.snapshot_id},
            ).fetchall()
        import math
        import random

        all_objs = [str(r[0]) for r in rows]
        picked_obj = random.Random(42).sample(all_objs, math.ceil(len(all_objs) * 0.2))[0]
        obj_path = store.resolve_repo_path(picked_obj)
        corrupted = bytearray(obj_path.read_bytes())
        corrupted[0] ^= 0x01
        obj_path.write_bytes(bytes(corrupted))

        with db_transaction(factory) as session:
            # Metadata check cannot detect silent content corruption (same size!)
            meta_after = verify_snapshot(
                session, store, snapshot_id=res.snapshot_id, depth="metadata"
            )
            assert meta_after.result == "ok"

            samp_after = verify_snapshot(
                session, store, snapshot_id=res.snapshot_id, depth="sampled", sample_seed=42
            )
            assert samp_after.result == "failed"
            assert any(f["kind"] == "object_hash_mismatch" for f in samp_after.failed_objects)

            full_after = verify_snapshot(session, store, snapshot_id=res.snapshot_id, depth="full")
            assert full_after.result == "failed"
            assert full_after.integrity_status == "failed"

            r6_count = session.execute(
                text("SELECT COUNT(*) FROM detections WHERE rule_id = 'R6'")
            ).scalar()
            assert r6_count and int(r6_count) >= 1

        # Tamper manifest JSON directly -> metadata detects manifest_hash_mismatch
        man_path = store.resolve_repo_path(f"manifests/{res.snapshot_id}.json")
        man_json = json.loads(man_path.read_text(encoding="utf-8"))
        man_json["file_count"] = 999
        man_path.write_text(json.dumps(man_json), encoding="utf-8")

        with db_transaction(factory) as session:
            man_check = verify_snapshot(
                session, store, snapshot_id=res.snapshot_id, depth="metadata"
            )
            assert man_check.result == "failed"
            assert any(f["kind"] == "manifest_hash_mismatch" for f in man_check.failed_objects)
    finally:
        engine.dispose()


def test_interrupted_backup_recovery_and_next_backup_succeeds(test_settings: Settings) -> None:
    """S13: killed/crashed backup is marked failed, emits R6, and next backup succeeds."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
        bkp = LocalBackupEngine(factory, store)

        with db_transaction(factory) as session:
            _, scope_id = _setup_scope(session, test_settings.cs_sandbox_root)

        crashed = bkp.create_backup(scope_id, simulate_crash_after_files=5)
        assert crashed.status == "failed"

        # Simulate orphan temp file + stuck 'writing' row from hard process kill
        orphan = store.resolve_repo_path("tmp/orphan_partial.tmp")
        orphan.write_bytes(b"leftover")
        stuck_job = new_ulid()
        stuck_snap = new_ulid()
        now = utc_now_iso()
        with db_transaction(factory) as session:
            session.execute(
                text(
                    "INSERT INTO backup_jobs (id, scope_id, trigger, status, started_at) "
                    "VALUES (:jid, :sid, 'manual', 'running', :now)"
                ),
                {"jid": stuck_job, "sid": scope_id, "now": now},
            )
            session.execute(
                text(
                    "INSERT INTO backup_snapshots "
                    "(id, scope_id, job_id, status, started_at, repo_rel_dir) "
                    "VALUES (:id, :sid, :jid, 'writing', :now, 'manifests/stuck.json')"
                ),
                {"id": stuck_snap, "sid": scope_id, "jid": stuck_job, "now": now},
            )

        recovered = recover_interrupted_backups(factory, store)
        assert recovered == 1
        assert not orphan.exists()

        # Next backup succeeds cleanly
        ok_res = bkp.create_backup(scope_id, trigger="manual")
        assert ok_res.status == "success"
        assert ok_res.file_count == 30
    finally:
        engine.dispose()


def test_backup_api_concurrency_limits_and_schedule(
    test_settings: Settings,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Verify backup API routes, 409 concurrency, verify limit, schedule, and no open restore."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    from backend.app.main import create_app

    app = create_app(test_settings, api_token_override="test-operator-token-abcd1234")
    with TestClient(app) as tc:
        factory = app.state.cs.session_factory
        with db_transaction(factory) as session:
            _, scope_id = _setup_scope(session, test_settings.cs_sandbox_root)

        # Manual backup API
        b_resp = tc.post(f"/api/v1/scopes/{scope_id}/backups", headers=mutating_headers)
        assert b_resp.status_code == 200
        snap_id = b_resp.json()["snapshot_id"]
        job_id = b_resp.json()["job_id"]

        assert tc.get(f"/api/v1/backup-jobs/{job_id}", headers=auth_headers).status_code == 200
        snaps = tc.get(f"/api/v1/scopes/{scope_id}/snapshots", headers=auth_headers).json()["items"]
        assert len(snaps) == 1
        assert tc.get(f"/api/v1/snapshots/{snap_id}", headers=auth_headers).status_code == 200
        files = tc.get(f"/api/v1/snapshots/{snap_id}/files?limit=50", headers=auth_headers).json()
        assert len(files["items"]) == 30

        # Verify API
        ver = tc.post(
            f"/api/v1/snapshots/{snap_id}/verify",
            headers=mutating_headers,
            json={"depth": "full"},
        )
        assert ver.status_code == 200
        assert ver.json()["integrity_status"] == "full_ok"

        # Full verify size limit guard (>500 files)
        with db_transaction(factory) as session:
            session.execute(
                text("UPDATE backup_snapshots SET file_count = :fc WHERE id = :sid"),
                {"fc": FULL_VERIFY_MAX_FILES + 1, "sid": snap_id},
            )
        too_big = tc.post(
            f"/api/v1/snapshots/{snap_id}/verify",
            headers=mutating_headers,
            json={"depth": "full"},
        )
        assert too_big.status_code == 422
        assert too_big.json()["error"]["code"] == "E_LIMIT_EXCEEDED"

        # Overlapping running job -> 409 Conflict
        with db_transaction(factory) as session:
            session.execute(
                text(
                    "INSERT INTO backup_jobs (id, scope_id, trigger, status, started_at) "
                    "VALUES (:jid, :sid, 'manual', 'running', :now)"
                ),
                {"jid": new_ulid(), "sid": scope_id, "now": utc_now_iso()},
            )
        conflict = tc.post(f"/api/v1/scopes/{scope_id}/backups", headers=mutating_headers)
        assert conflict.status_code == 409

        # Direct backup_engine lock test
        engine_lock = app.state.cs.backup_engine._get_scope_lock(scope_id)
        assert engine_lock.acquire(blocking=False)
        try:
            with pytest.raises(BackupConflictError):
                app.state.cs.backup_engine.create_backup(scope_id)
        finally:
            engine_lock.release()

        # Schedule GET / PUT
        sched_get = tc.get("/api/v1/backup/schedule", headers=auth_headers)
        assert sched_get.status_code == 200
        sched_put = tc.put(
            "/api/v1/backup/schedule",
            headers=mutating_headers,
            json={"interval_s": 120, "enabled": True},
        )
        assert sched_put.status_code == 200
        assert sched_put.json()["interval_s"] == 120

        # Ensure no unrestricted restore endpoint exists in M3
        no_restore = tc.post("/api/v1/restorations", headers=mutating_headers, json={})
        assert no_restore.status_code in (404, 405)

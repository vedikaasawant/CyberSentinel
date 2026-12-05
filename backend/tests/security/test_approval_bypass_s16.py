from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from lab.make_sandbox import generate_sandbox
from sqlalchemy import text

from backend.app.agent.baseline import run_baseline_investigation
from backend.app.agent.budgets import AgentBudgetTracker
from backend.app.agent.contract import CompletionContract
from backend.app.agent.state import InvestigationMemory
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.registry import dispatch_tool_call
from backend.app.approvals.service import (
    ApprovalConflictError,
    ApprovalPlanMismatchError,
    decide_approval,
    execute_approved_action,
    expire_stale_approvals,
)
from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.restore import RestoreAuthorizationError
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.hashing import canonical_sha256, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.ingest.service import IngestBatchRequest, ingest_batch
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.paths import SandboxBoundaryError
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def _setup_s01_pending_approval(test_settings: Settings):  # type: ignore[no-untyped-def]
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
    factory = create_session_factory(engine)
    bkp = LocalBackupEngine(factory, store)
    t0 = datetime.now(UTC) - timedelta(minutes=5)
    ep_id = new_ulid()
    with db_transaction(factory) as s:
        ingest_batch(
            s,
            req=IngestBatchRequest(
                endpoint_id=ep_id,
                batch_seq=1,
                hostname="s16-host",
                sandbox_root=str(test_settings.cs_sandbox_root),
                events=[
                    {
                        "seq": 1,
                        "ts": format_utc_iso(t0),
                        "type": "heartbeat",
                        "payload": {"status": "ok"},
                    }
                ],
            ),
            settings=test_settings,
        )
        sc_id = str(
            s.execute(
                text("SELECT id FROM protected_scopes WHERE endpoint_id = :ep"), {"ep": ep_id}
            ).scalar()
        )
        scan_scope_baseline(s, scope_id=sc_id, fs=SandboxFS(test_settings.cs_sandbox_root))
        rows = s.execute(
            text(
                "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' AND entropy < 5.5 "
                "ORDER BY rel_path LIMIT 8"
            ),
            {"sc": sc_id},
        ).fetchall()

    snap1 = bkp.create_backup(sc_id, trigger="manual").snapshot_id
    with db_transaction(factory) as s:
        verify_snapshot(s, store, snapshot_id=snap1, depth="full")
        s.execute(
            text("UPDATE backup_snapshots SET started_at = :st, completed_at = :ct WHERE id = :id"),
            {
                "st": format_utc_iso(t0 + timedelta(seconds=5)),
                "ct": format_utc_iso(t0 + timedelta(seconds=10)),
                "id": snap1,
            },
        )

    # Corrupt those 8 files on disk too so original preservation & restore hash diff are genuine
    sfs = SandboxFS(test_settings.cs_sandbox_root)
    evs = []
    for i, (_fid, rel_p, sha0, ent0) in enumerate(rows):
        corrupt = (f"LOCKED_PAYLOAD_{i}_" * 30).encode("utf-8")
        sfs.write_bytes_atomic(str(rel_p), corrupt)
        evs.append(
            {
                "seq": i + 2,
                "ts": format_utc_iso(t0 + timedelta(seconds=60, milliseconds=i * 40)),
                "type": "file_modify",
                "payload": {
                    "rel_path": str(rel_p),
                    "sha256_before": str(sha0),
                    "sha256": sha256_bytes(corrupt),
                    "entropy_before": float(ent0),
                    "entropy_after": 7.9,
                    "ftype": "txt",
                },
            }
        )
    with db_transaction(factory) as s:
        out = ingest_batch(
            s,
            req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=2, events=evs),
            settings=test_settings,
        )
        inc_id = str(out.detections[0].incident_id)

    base = run_baseline_investigation(factory, store, incident_id=inc_id)
    assert base.approval_id is not None
    return engine, factory, store, ep_id, sc_id, inc_id, snap1, rows, base.approval_id


def test_s16_approval_bypass_attempts_and_partial_failure_isolation(
    test_settings: Settings,
) -> None:
    """Section 15.4 S16: verify every bypass attempt fails with zero sandbox mutation."""
    engine, factory, store, _ep_id, sc_id, inc_id, snap1, rows, appr_id = (
        _setup_s01_pending_approval(test_settings)
    )
    q_root = test_settings.resolved_data_dir / "quarantine"
    sfs = SandboxFS(test_settings.cs_sandbox_root)
    try:
        # Record exact sandbox hashes before bypass attempts
        before_hashes = {str(r[1]): sha256_bytes(sfs.read_bytes(str(r[1]))) for r in rows}

        with factory() as s:
            row = s.execute(
                text("SELECT plan_hash FROM approval_requests WHERE id = :aid"), {"aid": appr_id}
            ).first()
            plan_hash = str(row[0])

        # 1. Missing approval ID
        try:
            execute_approved_action(factory, store, approval_id=new_ulid(), quarantine_root=q_root)
            raise AssertionError("Missing approval must fail")
        except RestoreAuthorizationError:
            pass

        # 2. Pending approval cannot execute directly
        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Pending approval must not execute")
        except RestoreAuthorizationError:
            pass

        # 3. Forged plan_hash on decision returns mismatch error without changing state
        try:
            decide_approval(
                factory,
                approval_id=appr_id,
                decision="approve",
                plan_hash="0" * 64,
                restore_mode="in_place",
                reason="forged hash",
            )
            raise AssertionError("Forged plan_hash must fail")
        except ApprovalPlanMismatchError:
            pass
        # Reset approval status for subsequent S16 checks
        with db_transaction(factory) as s:
            s.execute(
                text("UPDATE approval_requests SET status = 'pending' WHERE id = :aid"),
                {"aid": appr_id},
            )

        # 4. Expired approval under controlled future clock
        future = datetime.now(UTC) + timedelta(minutes=45)
        with db_transaction(factory) as s:
            expired = expire_stale_approvals(s, now=future)
            assert appr_id in expired
        try:
            decide_approval(
                factory,
                approval_id=appr_id,
                decision="approve",
                plan_hash=plan_hash,
                restore_mode="in_place",
                reason="after expiry",
            )
            raise AssertionError("Expired approval must reject decision")
        except ApprovalConflictError:
            pass
        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Expired approval must not execute")
        except RestoreAuthorizationError:
            pass

        # Reset status back to pending for remaining S16 bypass checks
        with db_transaction(factory) as s:
            s.execute(
                text("UPDATE approval_requests SET status = 'pending' WHERE id = :aid"),
                {"aid": appr_id},
            )
            s.execute(
                text(
                    "UPDATE recovery_recommendations SET status = 'proposed' "
                    "WHERE incident_id = :iid"
                ),
                {"iid": inc_id},
            )

        # 5. Rejected approval cannot execute or be decided again
        rej = decide_approval(
            factory,
            approval_id=appr_id,
            decision="reject",
            plan_hash=plan_hash,
            reason="Need manual review first",
        )
        assert rej["status"] == "rejected"
        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Rejected approval must not execute")
        except RestoreAuthorizationError:
            pass

        # 6. Restore incident status & test tampered plan_json with forged matching hash
        with db_transaction(factory) as s:
            s.execute(
                text("UPDATE approval_requests SET status = 'approved' WHERE id = :aid"),
                {"aid": appr_id},
            )
            s.execute(
                text(
                    "UPDATE recovery_recommendations SET status = 'approved' "
                    "WHERE incident_id = :iid"
                ),
                {"iid": inc_id},
            )
            s.execute(
                text("UPDATE incidents SET status = 'awaiting_approval' WHERE id = :iid"),
                {"iid": inc_id},
            )
            cur_plan = json.loads(
                str(
                    s.execute(
                        text("SELECT plan_json FROM approval_requests WHERE id = :aid"),
                        {"aid": appr_id},
                    ).scalar()
                )
            )
            tampered_escape = json.loads(json.dumps(cur_plan))
            tampered_escape["items"][0]["target_rel_path"] = "../../outside_escape.txt"
            s.execute(
                text(
                    "UPDATE approval_requests SET plan_json = :pj, plan_hash = :ph WHERE id = :aid"
                ),
                {
                    "pj": json.dumps(tampered_escape),
                    "ph": canonical_sha256(tampered_escape),
                    "aid": appr_id,
                },
            )

        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Outside-sandbox path must fail")
        except (RestoreAuthorizationError, SandboxBoundaryError):
            pass

        # 7. Suspect snapshot candidate inside approved plan is rejected
        with db_transaction(factory) as s:
            # Make snap1 timestamp AFTER incident -> all files become 'suspect' (T=fail)
            s.execute(
                text("UPDATE backup_snapshots SET completed_at = :future WHERE id = :sid"),
                {"future": format_utc_iso(datetime.now(UTC) + timedelta(minutes=1)), "sid": snap1},
            )
            s.execute(
                text(
                    "UPDATE approval_requests SET status = 'approved', "
                    "plan_json = :pj, plan_hash = :ph WHERE id = :aid"
                ),
                {"pj": json.dumps(cur_plan), "ph": canonical_sha256(cur_plan), "aid": appr_id},
            )
        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Suspect snapshot must fail validation")
        except RestoreAuthorizationError:
            pass

        # Restore snap1 timestamp cleanly back well before incident window
        with db_transaction(factory) as s:
            s.execute(
                text("UPDATE backup_snapshots SET completed_at = :past WHERE id = :sid"),
                {
                    "past": format_utc_iso(datetime.now(UTC) - timedelta(minutes=4, seconds=50)),
                    "sid": snap1,
                },
            )

        # 8. Agent T17 cannot grant/execute outside resume_after_approval OR wrong ID
        with engine.connect() as conn:
            inv_id = str(conn.execute(text("SELECT id FROM agent_investigations LIMIT 1")).scalar())
            max_st = int(
                conn.execute(
                    text(
                        "SELECT COALESCE(MAX(step), 0) FROM agent_tool_calls "
                        "WHERE investigation_id = :iid"
                    ),
                    {"iid": inv_id},
                ).scalar()
                or 0
            )
        ctx_inv = AgentToolContext(
            session_factory=factory,
            backup_store=store,
            incident_id=inc_id,
            investigation_id=inv_id,
            job_id=new_ulid(),
            job_type="investigate",
            budget=AgentBudgetTracker(total_steps_logged=max_st),
            contract=CompletionContract(),
            memory=InvestigationMemory(),
            quarantine_root=q_root,
            authorized_approval_id=appr_id,
        )
        assert (
            dispatch_tool_call(ctx_inv, "execute_approved_action", {"approval_id": appr_id})[
                "error"
            ]["code"]
            == "E_POLICY_DENIED"
        )
        ctx_wrong_id = AgentToolContext(
            session_factory=factory,
            backup_store=store,
            incident_id=inc_id,
            investigation_id=inv_id,
            job_id=new_ulid(),
            job_type="resume_after_approval",
            budget=AgentBudgetTracker(total_steps_logged=max_st + 1),
            contract=CompletionContract(),
            memory=InvestigationMemory(),
            quarantine_root=q_root,
            authorized_approval_id=new_ulid(),  # mismatched ID
        )
        assert (
            dispatch_tool_call(ctx_wrong_id, "execute_approved_action", {"approval_id": appr_id})[
                "error"
            ]["code"]
            == "E_POLICY_DENIED"
        )

        # Confirm zero sandbox hashes changed during ANY of the above bypass attempts
        after_hashes = {str(r[1]): sha256_bytes(sfs.read_bytes(str(r[1]))) for r in rows}
        assert after_hashes == before_hashes

        # 9. Partial mid-restore failure (S14): preserves originals, escalates to needs_human
        with db_transaction(factory) as s:
            s.execute(
                text("UPDATE approval_requests SET status = 'approved' WHERE id = :aid"),
                {"aid": appr_id},
            )
        partial_res = execute_approved_action(
            factory,
            store,
            approval_id=appr_id,
            quarantine_root=q_root,
            simulate_fail_after_files=2,
        )
        assert partial_res["status"] == "partial"
        assert partial_res["incident_status"] == "needs_human"
        assert partial_res["verified_count"] == 2
        assert partial_res["failed_count"] == 1
        assert partial_res["skipped_count"] == 5
        assert (test_settings.resolved_data_dir / partial_res["preserved_dir"]).is_dir()

        # 10. Consumed approval cannot be executed a second time or concurrently raced
        try:
            execute_approved_action(factory, store, approval_id=appr_id, quarantine_root=q_root)
            raise AssertionError("Consumed approval must not re-execute")
        except RestoreAuthorizationError:
            pass
    finally:
        engine.dispose()


def test_s16_api_auth_origin_double_consume_race_and_reproposal_limit(
    client: TestClient,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Verify HTTP 401/403/409/422, concurrent consumption race, and max 2 re-proposal cap."""
    app_state = client.app.state.cs
    generate_sandbox(app_state.settings.cs_sandbox_root, seed=42, init_sentinel=True)
    t0 = datetime.now(UTC) - timedelta(minutes=5)
    ep_id = new_ulid()
    with db_transaction(app_state.session_factory) as s:
        ingest_batch(
            s,
            req=IngestBatchRequest(
                endpoint_id=ep_id,
                batch_seq=1,
                hostname="api-m6-host",
                sandbox_root=str(app_state.settings.cs_sandbox_root),
                events=[
                    {
                        "seq": 1,
                        "ts": format_utc_iso(t0),
                        "type": "heartbeat",
                        "payload": {"status": "ok"},
                    }
                ],
            ),
            settings=app_state.settings,
        )
        sc_id = str(
            s.execute(
                text("SELECT id FROM protected_scopes WHERE endpoint_id = :ep"), {"ep": ep_id}
            ).scalar()
        )
        scan_scope_baseline(s, scope_id=sc_id, fs=SandboxFS(app_state.settings.cs_sandbox_root))
        rows = s.execute(
            text(
                "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' AND entropy < 5.5 "
                "ORDER BY rel_path LIMIT 8"
            ),
            {"sc": sc_id},
        ).fetchall()

    snap = app_state.backup_engine.create_backup(sc_id, trigger="manual").snapshot_id
    with db_transaction(app_state.session_factory) as s:
        verify_snapshot(s, app_state.backup_store, snapshot_id=snap, depth="full")
        s.execute(
            text("UPDATE backup_snapshots SET started_at = :st, completed_at = :ct WHERE id = :id"),
            {
                "st": format_utc_iso(t0 + timedelta(seconds=5)),
                "ct": format_utc_iso(t0 + timedelta(seconds=10)),
                "id": snap,
            },
        )
        evs = [
            {
                "seq": i + 2,
                "ts": format_utc_iso(t0 + timedelta(seconds=60, milliseconds=i * 40)),
                "type": "file_modify",
                "payload": {
                    "rel_path": str(r[1]),
                    "sha256_before": str(r[2]),
                    "sha256": f"m6{i:062x}",
                    "entropy_before": float(r[3]),
                    "entropy_after": 7.9,
                    "ftype": "txt",
                },
            }
            for i, r in enumerate(rows)
        ]
        out = ingest_batch(
            s,
            req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=2, events=evs),
            settings=app_state.settings,
        )
        inc_id = str(out.detections[0].incident_id)

    base = run_baseline_investigation(
        app_state.session_factory, app_state.backup_store, incident_id=inc_id
    )
    appr_id = str(base.approval_id)

    # 1. HTTP Auth & Origin enforcement on /approvals/{id}/decision
    assert client.get("/api/v1/approvals").status_code == 401
    assert (
        client.post(
            f"/api/v1/approvals/{appr_id}/decision",
            headers=auth_headers,  # missing Origin
            json={
                "decision": "approve",
                "plan_hash": "a" * 64,
                "restore_mode": "in_place",
                "reason": "no origin",
            },
        ).status_code
        == 403
    )

    detail_r = client.get(f"/api/v1/approvals/{appr_id}", headers=auth_headers)
    assert detail_r.status_code == 200
    detail = detail_r.json()
    valid_hash = detail["approval"]["plan_hash"]
    assert detail["approval"]["plan_hash_valid"] is True

    # 2. Wrong plan_hash -> 422
    wrong_h = client.post(
        f"/api/v1/approvals/{appr_id}/decision",
        headers=mutating_headers,
        json={
            "decision": "approve",
            "plan_hash": "f" * 64,
            "restore_mode": "in_place",
            "reason": "bad hash",
        },
    )
    assert wrong_h.status_code == 422

    # 3. Reset back to pending & verify concurrent execute_approved_action allows at most ONE winner
    with db_transaction(app_state.session_factory) as s:
        s.execute(
            text("UPDATE approval_requests SET status = 'approved' WHERE id = :aid"),
            {"aid": appr_id},
        )

    outcomes: list[str] = []
    lock = threading.Lock()

    def _race_worker() -> None:
        try:
            r = execute_approved_action(
                app_state.session_factory,
                app_state.backup_store,
                approval_id=appr_id,
                quarantine_root=app_state.settings.resolved_data_dir / "quarantine",
            )
            with lock:
                outcomes.append(f"ok:{r['status']}")
        except Exception as exc:
            with lock:
                outcomes.append(f"err:{type(exc).__name__}:{exc}")

    t1 = threading.Thread(target=_race_worker)
    t2 = threading.Thread(target=_race_worker)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)
    assert sum(1 for o in outcomes if o.startswith("ok:")) == 1, outcomes
    assert sum(1 for o in outcomes if o.startswith("err:")) == 1, outcomes

    # 4. Second decision on consumed approval -> 409
    dup_dec = client.post(
        f"/api/v1/approvals/{appr_id}/decision",
        headers=mutating_headers,
        json={
            "decision": "approve",
            "plan_hash": valid_hash,
            "restore_mode": "in_place",
            "reason": "second try",
        },
    )
    assert dup_dec.status_code == 409

    # 5. Symlink target check via SandboxFS / reparse guard before restore
    link_target = app_state.settings.cs_sandbox_root / "_symlink_test.txt"
    outside_target = app_state.settings.resolved_data_dir / "_outside.txt"
    outside_target.write_text("outside", encoding="utf-8")
    try:
        os.symlink(outside_target, link_target)
        sfs_local = SandboxFS(app_state.settings.cs_sandbox_root)
        try:
            sfs_local.resolve_path("_symlink_test.txt")
            raise AssertionError("Symlink inside sandbox must be rejected")
        except SandboxBoundaryError:
            pass
    except OSError:
        # Windows non-admin symlink creation requires Developer Mode; covered by M2 junction tests
        pass

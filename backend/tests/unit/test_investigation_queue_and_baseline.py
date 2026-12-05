from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from lab.make_sandbox import generate_sandbox
from sqlalchemy import text

from backend.app.agent.baseline import run_baseline_investigation
from backend.app.agent.queue import (
    JobEnqueueConflictError,
    enqueue_investigation_job,
    fail_job,
    lease_next_job,
    recover_interrupted_jobs,
)
from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.detect.engine import evaluate_events
from backend.app.detect.rules.base import StoredEventView
from backend.app.ingest.service import IngestBatchRequest, ingest_batch
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def _seed_scope(session_factory, test_settings: Settings, ts: str) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    ep_id = new_ulid()
    with db_transaction(session_factory) as session:
        ingest_batch(
            session,
            req=IngestBatchRequest(
                endpoint_id=ep_id,
                batch_seq=1,
                hostname="q-host",
                sandbox_root=str(test_settings.cs_sandbox_root),
                events=[{"seq": 1, "ts": ts, "type": "heartbeat", "payload": {"status": "ok"}}],
            ),
            settings=test_settings,
        )
        sc_id = str(
            session.execute(
                text("SELECT id FROM protected_scopes WHERE endpoint_id = :ep"), {"ep": ep_id}
            ).scalar()
        )
    return ep_id, sc_id


def test_investigation_queue_idempotency_concurrency_retries_and_recovery(
    test_settings: Settings,
) -> None:
    """Verify idempotent queue, duplicate prevention, bounded retries, and crash recovery."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        now = format_utc_iso(datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC))
        ep_id, sc_id = _seed_scope(factory, test_settings, now)
        inc_id = new_ulid()

        with db_transaction(factory) as session:
            session.execute(
                text(
                    """
                    INSERT INTO incidents (
                      id, endpoint_id, scope_id, title, category, status,
                      rule_severity, dedupe_key, detected_at, created_at
                    )
                    VALUES (
                      :id, :ep, :sc, 'Q Test', 'ransomware_like', 'queued',
                      'high', :dk, :ts, :ts
                    )
                    """
                ),
                {"id": inc_id, "ep": ep_id, "sc": sc_id, "dk": new_ulid(), "ts": now},
            )
            e1 = enqueue_investigation_job(
                session,
                incident_id=inc_id,
                job_type="investigate",
                idempotency_key=f"inv:{inc_id}:1",
            )
            e2 = enqueue_investigation_job(
                session,
                incident_id=inc_id,
                job_type="investigate",
                idempotency_key=f"inv:{inc_id}:1",
            )
            assert e1.created is True
            assert e2.created is False
            assert e1.job_id == e2.job_id

            with pytest.raises(JobEnqueueConflictError):
                enqueue_investigation_job(
                    session,
                    incident_id=inc_id,
                    job_type="reinvestigate",
                    idempotency_key=f"inv:{inc_id}:2",
                )

        # Lease job -> disallow concurrent duplicate lease; simulate crash recovery
        j1 = lease_next_job(factory)
        assert j1 is not None and j1.attempts == 1
        assert lease_next_job(factory) is None

        # Simulate interrupted running agent_investigation row on restart
        with db_transaction(factory) as session:
            session.execute(
                text(
                    """
                    INSERT INTO agent_investigations (
                      id, incident_id, job_id, mode, status, state_json, started_at
                    )
                    VALUES (:id, :iid, :jid, 'baseline', 'running', '{}', :ts)
                    """
                ),
                {"id": new_ulid(), "iid": inc_id, "jid": j1.id, "ts": now},
            )
        rec = recover_interrupted_jobs(factory)
        assert rec == {"requeued": 1, "dead": 0}

        # Lease attempts 2 & 3 -> fail_job hits max_attempts=3 -> status 'dead' + needs_human
        j2 = lease_next_job(factory)
        assert j2 is not None and j2.attempts == 2
        assert fail_job(factory, j2.id, error="err2", retry_delay_s=0) == "queued"

        j3 = lease_next_job(factory)
        assert j3 is not None and j3.attempts == 3
        assert fail_job(factory, j3.id, error="err3", retry_delay_s=0) == "dead"

        with factory() as session:
            inc_st = session.execute(
                text("SELECT status FROM incidents WHERE id = :id"), {"id": inc_id}
            ).scalar()
            assert inc_st == "needs_human"
    finally:
        engine.dispose()


def test_baseline_reproducibility_benign_vs_attack_and_no_clean_snapshot_escalation(
    test_settings: Settings,
) -> None:
    """Verify baseline across S01 recovery, S08 benign closure, and S05 escalation."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
    try:
        factory = create_session_factory(engine)
        bkp_engine = LocalBackupEngine(factory, store)
        t0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
        ep_id, sc_id = _seed_scope(factory, test_settings, format_utc_iso(t0))

        with db_transaction(factory) as session:
            scan_scope_baseline(
                session, scope_id=sc_id, fs=SandboxFS(test_settings.cs_sandbox_root)
            )

        # Healthy verified Snapshot 1 at T0, plus backdate 30s so T cleanly passes
        snap1 = bkp_engine.create_backup(sc_id, trigger="manual")
        with db_transaction(factory) as session:
            verify_snapshot(session, store, snapshot_id=snap1.snapshot_id, depth="full")
            session.execute(
                text(
                    "UPDATE backup_snapshots "
                    "SET started_at = :st, completed_at = :ct WHERE id = :id"
                ),
                {
                    "st": format_utc_iso(t0 - timedelta(seconds=35)),
                    "ct": format_utc_iso(t0 - timedelta(seconds=30)),
                    "id": snap1.snapshot_id,
                },
            )

        # Case 1: S01-like high-entropy attack on 10 files -> awaiting_approval on 10 files
        with factory() as session:
            fids = session.execute(
                text(
                    "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                    "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' "
                    "ORDER BY rel_path LIMIT 10"
                ),
                {"sc": sc_id},
            ).fetchall()

        evs = []
        seq = 2
        for i, (_fid, rel_p, sha0, ent0) in enumerate(fids):
            evs.append(
                {
                    "seq": seq,
                    "ts": format_utc_iso(t0 + timedelta(seconds=1, milliseconds=i * 50)),
                    "type": "file_modify",
                    "payload": {
                        "rel_path": str(rel_p),
                        "sha256_before": str(sha0),
                        "sha256": f"{i + 1:064x}",
                        "entropy_before": float(ent0),
                        "entropy_after": 7.9,
                        "ftype": "txt",
                    },
                }
            )
            seq += 1

        with db_transaction(factory) as session:
            out1 = ingest_batch(
                session,
                req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=2, events=evs),
                settings=test_settings,
            )
            inc1 = str(out1.detections[0].incident_id)
            j1 = str(
                session.execute(
                    text("SELECT id FROM agent_jobs WHERE incident_id = :iid LIMIT 1"),
                    {"iid": inc1},
                ).scalar()
            )

        res1 = run_baseline_investigation(factory, store, incident_id=inc1, job_id=j1)
        assert res1.classification == "ransomware_like"
        assert res1.incident_status == "awaiting_approval"
        assert res1.affected_direct_count == 10
        assert res1.recommended_snapshot_id == snap1.snapshot_id
        assert res1.approval_id is not None

        with factory() as session:
            rec_item_count = session.execute(
                text("SELECT COUNT(*) FROM recommendation_items WHERE recommendation_id = :rid"),
                {"rid": res1.recommendation_id},
            ).scalar()
            assert rec_item_count == 10  # Only directly affected files, NOT all 30 files!

        # Case 2: Re-running baseline on same incident reproduces exact classification & snap
        res1_again = run_baseline_investigation(factory, store, incident_id=inc1, job_id=None)
        assert res1_again.classification == res1.classification
        assert res1_again.recommended_snapshot_id == res1.recommended_snapshot_id

        # Case 3: Benign low-entropy formatter R1 burst -> closed_benign (no restore approval)
        ep_b, sc_b = _seed_scope(factory, test_settings, format_utc_iso(t0))
        inc_b = new_ulid()
        with db_transaction(factory) as session:
            scan_scope_baseline(session, scope_id=sc_b, fs=SandboxFS(test_settings.cs_sandbox_root))
            b_rows = session.execute(
                text(
                    "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                    "WHERE scope_id = :sc AND ftype = 'txt' "
                    "AND rel_path NOT LIKE '%.canary_%' ORDER BY rel_path LIMIT 8"
                ),
                {"sc": sc_b},
            ).fetchall()
            views_b = []
            for idx, (_fid, rel_p, sha0, ent0) in enumerate(b_rows):
                pj = json.dumps(
                    {
                        "rel_path_untrusted": str(rel_p),
                        "sha256_before": str(sha0),
                        "sha256": f"b{idx:063x}",
                        "entropy_before": float(ent0),
                        "entropy_after": float(ent0) + 0.02,
                        "ftype": "txt",
                    }
                )
                r = session.execute(
                    text(
                        """
                        INSERT INTO telemetry_events (
                          endpoint_id, seq, ts, received_at, type,
                          payload_json, payload_sha256, tainted
                        )
                        VALUES (:ep, :seq, :ts, :ts, 'file_modify', :pj, 'bb', 0)
                        """
                    ),
                    {
                        "ep": ep_b,
                        "seq": idx + 2,
                        "ts": format_utc_iso(t0 + timedelta(milliseconds=idx * 100)),
                        "pj": pj,
                    },
                )
                views_b.append(
                    StoredEventView(
                        id=int(r.lastrowid),  # type: ignore[arg-type]
                        endpoint_id=ep_b,
                        seq=idx + 2,
                        ts=format_utc_iso(t0 + timedelta(milliseconds=idx * 100)),
                        type="file_modify",
                        payload=json.loads(pj),
                        tainted=False,
                    )
                )
            dets_b = evaluate_events(
                session,
                endpoint_id=ep_b,
                sandbox_root=str(test_settings.cs_sandbox_root),
                new_events=views_b,
            )
            inc_b = str(dets_b[0].incident_id)
        res_b = run_baseline_investigation(factory, store, incident_id=inc_b)
        assert res_b.classification == "benign_bulk_change"
        assert res_b.incident_status == "closed_benign"
        assert res_b.approval_id is None

        # Case 4: Endpoint with zero clean snapshots -> escalates to needs_human cleanly
        ep_n, _ = _seed_scope(factory, test_settings, format_utc_iso(t0))
        with db_transaction(factory) as session:
            n_inc = new_ulid()
            session.execute(
                text(
                    """
                    INSERT INTO incidents (
                      id, endpoint_id, scope_id, title, category, status,
                      rule_severity, dedupe_key, first_suspicious_at,
                      last_event_at, detected_at, created_at
                    )
                    VALUES (
                      :id, :ep, NULL, 'No backup endpoint', 'ransomware_like', 'queued',
                      'high', :dk, :ts, :ts, :ts, :ts
                    )
                    """
                ),
                {"id": n_inc, "ep": ep_n, "dk": new_ulid(), "ts": format_utc_iso(t0)},
            )
            session.execute(
                text(
                    "INSERT INTO detections (id, rule_id, endpoint_id, incident_id, "
                    "ts, severity, summary, event_ids_json, dedupe_key) "
                    "VALUES (:id, 'R3', :ep, :iid, :ts, 'high', 'R3 surge', '[]', :dk)"
                ),
                {
                    "id": new_ulid(),
                    "ep": ep_n,
                    "iid": n_inc,
                    "ts": format_utc_iso(t0),
                    "dk": new_ulid(),
                },
            )
        res_n = run_baseline_investigation(factory, store, incident_id=n_inc)
        assert res_n.incident_status == "needs_human"
        assert res_n.approval_id is None
    finally:
        engine.dispose()

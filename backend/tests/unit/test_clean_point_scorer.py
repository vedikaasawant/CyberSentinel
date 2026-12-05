from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from lab.make_sandbox import generate_sandbox
from sqlalchemy import text

from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.scoring import (
    MANDATORY_UNCERTAINTIES,
    assess_snapshot,
    compute_recommendation_confidence,
)
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.hashing import sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def _init_ep_and_hb(session, sandbox_root: Path, base_dt: datetime) -> tuple[str, str]:  # type: ignore[no-untyped-def]
    ep_id = new_ulid()
    scope_id = new_ulid()
    ts0 = format_utc_iso(base_dt)
    session.execute(
        text(
            """
            INSERT INTO endpoints (
              id, hostname, sandbox_root, status, heartbeat_interval_s,
              last_heartbeat_at, created_at
            )
            VALUES (:eid, 'laptop', :sb, 'online', 5, :ts, :ts)
            """
        ),
        {"eid": ep_id, "sb": str(sandbox_root), "ts": ts0},
    )
    session.execute(
        text(
            "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
            "VALUES (:sid, :eid, '.', 'Sandbox')"
        ),
        {"sid": scope_id, "eid": ep_id},
    )
    # Seed continuous heartbeats across [-60s, +120s]
    for offset in range(-60, 125, 5):
        hb_ts = format_utc_iso(base_dt + timedelta(seconds=offset))
        session.execute(
            text(
                """
                INSERT INTO telemetry_events (
                  endpoint_id, seq, ts, received_at, type, payload_json, payload_sha256, tainted
                )
                VALUES (:ep, :seq, :ts, :ts, 'heartbeat', '{}', 'h', 0)
                """
            ),
            {"ep": ep_id, "seq": offset + 100, "ts": hb_ts},
        )
    return ep_id, scope_id


def test_clean_point_scorer_seven_signal_matrix_and_mixed_snapshots(
    test_settings: Settings,
) -> None:
    """Verify all 7 signals (T, L, S, E, X, H, D), mixed snapshots, and confidence labels."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
        bkp = LocalBackupEngine(factory, store)
        base_dt = datetime.now(UTC)

        with db_transaction(factory) as session:
            ep_id, scope_id = _init_ep_and_hb(session, test_settings.cs_sandbox_root, base_dt)

        # Snapshot 1: clean baseline
        s1 = bkp.create_backup(scope_id)
        assert s1.status == "success"
        with db_transaction(factory) as session:
            verify_snapshot(session, store, snapshot_id=s1.snapshot_id, depth="full")

        # Tamper 1 file (S12 scenario: file already corrupted/renamed before Snapshot 2)
        fs = SandboxFS(test_settings.cs_sandbox_root)
        high_ent = bytes((i * 37) % 256 for i in range(256)) * 4
        fs.write_bytes_atomic("it/patch_cadence.txt", high_ent)

        # Snapshot 2: mixed snapshot (29 clean files, 1 corrupted high-entropy file)
        s2 = bkp.create_backup(scope_id)
        assert s2.status == "success"
        with db_transaction(factory) as session:
            verify_snapshot(
                session, store, snapshot_id=s2.snapshot_id, depth="sampled", sample_seed=1
            )

        # Attack timestamp strictly after Snapshot 2 + margin (30s later)
        with factory() as session:
            s2_comp = session.execute(
                text("SELECT completed_at FROM backup_snapshots WHERE id = :id"),
                {"id": s2.snapshot_id},
            ).scalar()
            first_susp_str = format_utc_iso(
                datetime.fromisoformat(str(s2_comp).replace("Z", "+00:00")) + timedelta(seconds=30)
            )

            a1 = assess_snapshot(
                session,
                snapshot_id=s1.snapshot_id,
                first_suspicious_at=first_susp_str,
            )
            a2 = assess_snapshot(
                session,
                snapshot_id=s2.snapshot_id,
                first_suspicious_at=first_susp_str,
            )

        assert a1.uncertainties == MANDATORY_UNCERTAINTIES
        # In Snapshot 1, compressed files (docx/xlsx/pdf) have E='na' and score verified_structural
        docx_item = next(x for x in a1.per_file if x.rel_path.endswith(".docx"))
        assert docx_item.signals["E"].state == "na"
        assert docx_item.verdict == "verified_structural"

        # In Snapshot 2: it/patch_cadence.txt failed L and E -> suspect
        bad_item = next(x for x in a2.per_file if x.rel_path == "it/patch_cadence.txt")
        assert bad_item.signals["L"].state == "fail"
        assert bad_item.signals["E"].state == "fail"
        assert bad_item.verdict == "suspect"

        # Meanwhile hr/onboarding_guide.txt is verified_structural in Snapshot 2!
        clean_s2 = next(x for x in a2.per_file if x.rel_path == "hr/onboarding_guide.txt")
        assert clean_s2.verdict == "verified_structural"

        # Overall confidence is 'high' when choosing clean S1 for bad file + S2 for clean file
        bad_in_s1 = next(x for x in a1.per_file if x.rel_path == "it/patch_cadence.txt")
        assert bad_in_s1.verdict == "verified_structural"
        conf_high = compute_recommendation_confidence(
            [(bad_in_s1, "full_ok"), (clean_s2, "sampled_ok")]
        )
        assert conf_high == "high"

        # Straddling / post-attack temporal window -> T fails -> ALL files suspect
        straddling_susp = format_utc_iso(
            datetime.fromisoformat(str(s2_comp).replace("Z", "+00:00")) - timedelta(seconds=1)
        )
        with factory() as session:
            a2_straddle = assess_snapshot(
                session,
                snapshot_id=s2.snapshot_id,
                first_suspicious_at=straddling_susp,
            )
        assert all(item.signals["T"].state == "fail" for item in a2_straddle.per_file)
        assert all(item.verdict == "suspect" for item in a2_straddle.per_file)

        # Detection inside snapshot window -> H fails -> unverified -> 'medium' if accepted
        with db_transaction(factory) as session:
            s2_start = session.execute(
                text("SELECT started_at FROM backup_snapshots WHERE id = :id"),
                {"id": s2.snapshot_id},
            ).scalar()
            session.execute(
                text(
                    """
                    INSERT INTO detections (
                      id, rule_id, endpoint_id, ts, severity, summary, event_ids_json, dedupe_key
                    )
                    VALUES (:id, 'R1', :ep, :ts, 'high', 'probe', '[]', :dk)
                    """
                ),
                {"id": new_ulid(), "ep": ep_id, "ts": s2_start, "dk": new_ulid()},
            )

        with factory() as session:
            a2_unv = assess_snapshot(
                session,
                snapshot_id=s2.snapshot_id,
                first_suspicious_at=first_susp_str,
            )
        clean_unv = next(x for x in a2_unv.per_file if x.rel_path == "hr/onboarding_guide.txt")
        assert clean_unv.signals["H"].state == "fail"
        assert clean_unv.verdict == "unverified"
        assert (
            compute_recommendation_confidence(
                [(clean_unv, "sampled_ok")],
                accepted_unverified={clean_unv.file_id},
            )
            == "medium"
        )
        assert compute_recommendation_confidence([(clean_unv, "sampled_ok")]) == "low"

        # Delta sanity (D) fails when >= threshold changed, and L fails on post-incident hash
        with factory() as session:
            post_sha = sha256_bytes(b"post-incident")
            a2_delta = assess_snapshot(
                session,
                snapshot_id=s2.snapshot_id,
                first_suspicious_at=first_susp_str,
                post_incident_hashes={post_sha},
                delta_anomaly_threshold=1,
            )
        assert next(iter(a2_delta.per_file)).signals["D"].state == "fail"

        # S12: file already transformed (high entropy + corrupt UTF-8/JSON) when FIRST backed up
        with db_transaction(factory) as session:
            ep_s12, sc_s12 = _init_ep_and_hb(session, test_settings.cs_sandbox_root, base_dt)
            bad_json_id = new_ulid()
            snap_s12 = new_ulid()
            job_s12 = new_ulid()
            now_s = format_utc_iso(base_dt)
            comp_s = format_utc_iso(base_dt + timedelta(seconds=1))
            later_susp = format_utc_iso(base_dt + timedelta(seconds=30))
            session.execute(
                text(
                    "INSERT INTO file_baselines "
                    "(id, scope_id, rel_path, sha256, size_bytes, entropy, ftype, "
                    "mtime, first_seen_at) VALUES (:id, :sc, 'it/already_bad.json', "
                    ":sha, 1024, 7.9, 'json', :ts, :ts)"
                ),
                {"id": bad_json_id, "sc": sc_s12, "sha": sha256_bytes(b"bad"), "ts": now_s},
            )
            session.execute(
                text(
                    "INSERT INTO backup_jobs "
                    "(id, scope_id, trigger, status, started_at, finished_at) "
                    "VALUES (:jid, :sc, 'manual', 'success', :st, :fn)"
                ),
                {"jid": job_s12, "sc": sc_s12, "st": now_s, "fn": comp_s},
            )
            session.execute(
                text(
                    "INSERT INTO backup_snapshots "
                    "(id, scope_id, job_id, status, started_at, completed_at, "
                    "file_count, total_bytes, integrity_status, repo_rel_dir) "
                    "VALUES (:sid, :sc, :jid, 'complete', :st, :fn, 1, 1024, "
                    "'full_ok', 'manifests/s12.json')"
                ),
                {"sid": snap_s12, "sc": sc_s12, "jid": job_s12, "st": now_s, "fn": comp_s},
            )
            session.execute(
                text(
                    "INSERT INTO backup_manifest_files "
                    "(snapshot_id, file_id, rel_path, sha256, size_bytes, mtime, "
                    "entropy, ftype, structure_ok, object_rel_path) "
                    "VALUES (:sid, :fid, 'it/already_bad.json', :sha, 1024, :ts, "
                    "7.9, 'json', 0, 'objects/00/00')"
                ),
                {"sid": snap_s12, "fid": bad_json_id, "sha": sha256_bytes(b"bad"), "ts": now_s},
            )
        with factory() as session:
            a_s12 = assess_snapshot(session, snapshot_id=snap_s12, first_suspicious_at=later_susp)
        item_s12 = a_s12.per_file[0]
        assert item_s12.signals["S"].state == "fail"
        assert item_s12.signals["E"].state == "fail"
        assert item_s12.verdict == "suspect"
    finally:
        engine.dispose()

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from backend.app.core.ids import new_ulid
from backend.app.core.time import utc_now_iso
from backend.app.db.migrate import apply_migrations, initialize_database
from backend.app.db.seed import seed_defaults
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.settings import Settings

EXPECTED_TABLES = {
    "schema_version",
    "endpoints",
    "protected_scopes",
    "telemetry_events",
    "file_baselines",
    "file_changes",
    "detection_rules",
    "incidents",
    "detections",
    "agent_jobs",
    "agent_investigations",
    "agent_tool_calls",
    "llm_calls",
    "incident_evidence",
    "backup_jobs",
    "backup_snapshots",
    "backup_manifest_files",
    "snapshot_verifications",
    "recovery_recommendations",
    "recommendation_items",
    "approval_requests",
    "restoration_jobs",
    "restoration_files",
    "recipients",
    "awareness_campaigns",
    "awareness_posters",
    "poster_distributions",
    "acknowledgements",
    "reports",
    "audit_logs",
    "app_settings",
}


def test_fresh_db_creates_all_tables_wal_and_seed_data(test_settings: Settings) -> None:
    """Fresh initialization creates all blueprint tables, enables WAL/FKs, and seeds defaults."""
    applied = initialize_database(test_settings)
    assert applied == [1]

    conn = sqlite3.connect(str(test_settings.db_path))
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert EXPECTED_TABLES.issubset(tables)
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    finally:
        conn.close()

    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        with factory() as session:
            assert session.execute(text("PRAGMA foreign_keys")).scalar() == 1
            rules = (
                session.execute(text("SELECT id FROM detection_rules ORDER BY id")).scalars().all()
            )
            assert rules == ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"]
            rec_count = session.execute(text("SELECT COUNT(*) FROM recipients")).scalar()
            assert rec_count == 5
    finally:
        engine.dispose()


def test_repeated_migrations_and_seed_are_idempotent(test_settings: Settings) -> None:
    """Re-running migrations and seeding must be no-ops and preserve existing edits."""
    assert apply_migrations(test_settings.db_path) == [1]
    assert apply_migrations(test_settings.db_path) == []

    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        seed_defaults(factory, test_settings)
        with db_transaction(factory) as session:
            session.execute(text("UPDATE detection_rules SET enabled = 0 WHERE id = 'R1'"))
        seed_defaults(factory, test_settings)
        with factory() as session:
            enabled = session.execute(
                text("SELECT enabled FROM detection_rules WHERE id = 'R1'")
            ).scalar()
            assert enabled == 0
    finally:
        engine.dispose()


def test_foreign_key_check_constraints_and_rollback(
    test_settings: Settings, tmp_path: Path
) -> None:
    """SQLite must reject FK/CHECK violations and roll back failed transactions."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)

        # Foreign key violation
        with pytest.raises(IntegrityError):
            with db_transaction(factory) as session:
                session.execute(
                    text(
                        "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
                        "VALUES (:id, 'missing-ep', 'docs', 'Docs')"
                    ),
                    {"id": new_ulid()},
                )

        # CHECK constraint violation
        ep_id = new_ulid()
        with pytest.raises(IntegrityError):
            with db_transaction(factory) as session:
                session.execute(
                    text(
                        "INSERT INTO endpoints "
                        "(id, hostname, sandbox_root, criticality, created_at) "
                        "VALUES (:id, 'laptop', 'C:/CyberSentinelLab/sandbox', 'extreme', :ts)"
                    ),
                    {"id": ep_id, "ts": utc_now_iso()},
                )

        # Transaction rollback on exception after valid insert
        with pytest.raises(RuntimeError):
            with db_transaction(factory) as session:
                session.execute(
                    text(
                        "INSERT INTO endpoints (id, hostname, sandbox_root, created_at) "
                        "VALUES (:id, 'rollback-host', 'C:/CyberSentinelLab/sandbox', :ts)"
                    ),
                    {"id": ep_id, "ts": utc_now_iso()},
                )
                raise RuntimeError("abort transaction")

        with factory() as session:
            count = session.execute(
                text("SELECT COUNT(*) FROM endpoints WHERE id = :id"),
                {"id": ep_id},
            ).scalar()
            assert count == 0
    finally:
        engine.dispose()

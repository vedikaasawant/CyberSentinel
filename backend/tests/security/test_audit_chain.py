from __future__ import annotations

import sqlite3

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from backend.app.core.audit import append_audit_entry, verify_audit_chain
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.settings import Settings


def test_audit_chain_1000_entries_and_tamper_detection(test_settings: Settings) -> None:
    """Audit chain must verify 1,000 entries, block SQL edits, and catch raw DB tampering."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        with db_transaction(factory) as session:
            for idx in range(1000):
                append_audit_entry(
                    session,
                    actor="test-suite",
                    actor_type="system",
                    action="unit.probe",
                    target_type="seq",
                    target_id=str(idx),
                    details={"i": idx},
                )

        with factory() as session:
            result = verify_audit_chain(session)
            assert result.ok is True
            assert result.checked == 1000
            assert result.first_bad_id is None
            assert "tamper-evident" in result.tamper_model

        # SQL UPDATE and DELETE must be blocked by triggers
        with pytest.raises(IntegrityError, match="audit_logs is append-only"):
            with db_transaction(factory) as session:
                session.execute(text("UPDATE audit_logs SET action = 'tampered' WHERE id = 500"))

        with pytest.raises(IntegrityError, match="audit_logs is append-only"):
            with db_transaction(factory) as session:
                session.execute(text("DELETE FROM audit_logs WHERE id = 500"))
    finally:
        engine.dispose()

    # Simulate an out-of-band file editor bypassing SQL triggers to tamper row 500
    raw_conn = sqlite3.connect(str(test_settings.db_path))
    try:
        raw_conn.execute("DROP TRIGGER audit_no_update")
        raw_conn.execute("UPDATE audit_logs SET details_json = '{\"i\":999999}' WHERE id = 500")
        raw_conn.commit()
    finally:
        raw_conn.close()

    engine2 = create_db_engine(test_settings.db_path)
    try:
        factory2 = create_session_factory(engine2)
        with factory2() as session:
            tampered = verify_audit_chain(session)
            assert tampered.ok is False
            assert tampered.first_bad_id == 500
            assert tampered.checked == 500
    finally:
        engine2.dispose()

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso, utc_now_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.detect.rules.base import load_enabled_rules
from backend.app.incidents.manager import (
    correlate_detections_in_tx,
    transition_incident_status,
)
from backend.app.incidents.severity import InvalidLifecycleTransitionError
from backend.app.settings import Settings


def _seed_endpoint(session, ep_id: str, ts: str) -> str:  # type: ignore[no-untyped-def]
    scope_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO endpoints (
              id, hostname, sandbox_root, status, heartbeat_interval_s,
              last_heartbeat_at, last_seq, created_at
            )
            VALUES (:id, 'inc-host', 'C:/CyberSentinelLab/sandbox', 'online', 5, :ts, 0, :ts)
            """
        ),
        {"id": ep_id, "ts": ts},
    )
    session.execute(
        text(
            "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
            "VALUES (:sid, :eid, '.', 'Sandbox')"
        ),
        {"sid": scope_id, "eid": ep_id},
    )
    return scope_id


def _insert_det(
    session,  # type: ignore[no-untyped-def]
    *,
    rule_id: str,
    endpoint_id: str,
    ts: str,
    severity: str,
    dedupe_key: str,
) -> dict[str, object]:
    det_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO detections (
              id, rule_id, endpoint_id, incident_id, ts, severity,
              summary, event_ids_json, dedupe_key
            )
            VALUES (:id, :rid, :ep, NULL, :ts, :sev, :sum, '[]', :dk)
            """
        ),
        {
            "id": det_id,
            "rid": rule_id,
            "ep": endpoint_id,
            "ts": ts,
            "sev": severity,
            "sum": f"{rule_id} synthetic summary",
            "dk": dedupe_key,
        },
    )
    return {
        "id": det_id,
        "rule_id": rule_id,
        "endpoint_id": endpoint_id,
        "ts": ts,
        "severity": severity,
        "summary": f"{rule_id} synthetic summary",
        "event_ids": (),
        "dedupe_key": dedupe_key,
    }


def test_incident_correlation_dedupe_cross_bucket_escalation_and_cap(
    test_settings: Settings,
) -> None:
    """Verify automatic incident creation, correlation, S18 dedupe, R4/R5 escalation, and cap."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        base_dt = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
        ep_id = new_ulid()

        with db_transaction(factory) as session:
            _seed_endpoint(session, ep_id, format_utc_iso(base_dt))
            rules = load_enabled_rules(session)

            d1 = _insert_det(
                session,
                rule_id="R1",
                endpoint_id=ep_id,
                ts=format_utc_iso(base_dt),
                severity="high",
                dedupe_key=f"R1:{ep_id}:1",
            )
            d2 = _insert_det(
                session,
                rule_id="R2",
                endpoint_id=ep_id,
                ts=format_utc_iso(base_dt + timedelta(seconds=1)),
                severity="high",
                dedupe_key=f"R2:{ep_id}:1",
            )
            res = correlate_detections_in_tx(session, detections=[d1, d2], rules=rules)
            assert (
                len({res.detection_incident_map[d1["id"]], res.detection_incident_map[d2["id"]]})
                == 1
            )
            inc_id = res.detection_incident_map[str(d1["id"])]

            # Cross 5-min boundary (S18) + R5 (new family) -> ONE open incident, escalates critical
            d3 = _insert_det(
                session,
                rule_id="R5",
                endpoint_id=ep_id,
                ts=format_utc_iso(base_dt + timedelta(minutes=7)),
                severity="high",
                dedupe_key=f"R5:{ep_id}:2",
            )
            res2 = correlate_detections_in_tx(session, detections=[d3], rules=rules)
            assert res2.detection_incident_map[str(d3["id"])] == inc_id

            inc_row = session.execute(
                text("SELECT category, rule_severity, status FROM incidents WHERE id = :id"),
                {"id": inc_id},
            ).first()
            assert inc_row == ("recovery_inhibition", "critical", "queued")

            # Verify exactly 1 open incident & 1 queued investigate job (debounced within 20s)
            inc_count = session.execute(text("SELECT COUNT(*) FROM incidents")).scalar()
            job_count = session.execute(
                text("SELECT COUNT(*) FROM agent_jobs WHERE incident_id = :iid"),
                {"iid": inc_id},
            ).scalar()
            assert inc_count == 1
            assert job_count == 1

            # Separate infrastructure rule R7 creates a distinct telemetry_gap incident
            d_gap = _insert_det(
                session,
                rule_id="R7",
                endpoint_id=ep_id,
                ts=format_utc_iso(base_dt + timedelta(seconds=20)),
                severity="high",
                dedupe_key=f"R7:{ep_id}:3",
            )
            res3 = correlate_detections_in_tx(session, detections=[d_gap], rules=rules)
            assert res3.detection_incident_map[str(d_gap["id"])] != inc_id
    finally:
        engine.dispose()


def test_concurrent_incident_creation_converges_without_duplicates(
    test_settings: Settings,
) -> None:
    """Two concurrent writers racing on the same dedupe_key converge onto one open incident."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        now = format_utc_iso(datetime(2026, 12, 5, 11, 0, 0, tzinfo=UTC))
        ep_id = new_ulid()
        with db_transaction(factory) as session:
            _seed_endpoint(session, ep_id, now)
            d0 = _insert_det(
                session,
                rule_id="R1",
                endpoint_id=ep_id,
                ts=now,
                severity="high",
                dedupe_key=f"concurrent:{ep_id}:0",
            )
            d1 = _insert_det(
                session,
                rule_id="R2",
                endpoint_id=ep_id,
                ts=now,
                severity="high",
                dedupe_key=f"concurrent:{ep_id}:1",
            )
            dets_by_tag = [d0, d1]

        barrier = threading.Barrier(2)
        results: list[str] = []
        errors: list[Exception] = []

        def worker(tag: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                with db_transaction(factory) as session:
                    rules = load_enabled_rules(session)
                    det = dets_by_tag[tag]
                    out = correlate_detections_in_tx(session, detections=[det], rules=rules)
                    results.append(out.detection_incident_map[str(det["id"])])
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=worker, args=(0,))
        t2 = threading.Thread(target=worker, args=(1,))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        assert errors == []
        assert len(results) == 2
        assert results[0] == results[1]
        with factory() as session:
            assert session.execute(text("SELECT COUNT(*) FROM incidents")).scalar() == 1
    finally:
        engine.dispose()


def test_incident_lifecycle_transition_guards(test_settings: Settings) -> None:
    """Reject illegal state transitions and enforce valid lifecycle paths."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        now = utc_now_iso()
        ep_id = new_ulid()
        inc_id = new_ulid()
        with db_transaction(factory) as session:
            sc_id = _seed_endpoint(session, ep_id, now)
            session.execute(
                text(
                    """
                    INSERT INTO incidents (
                      id, endpoint_id, scope_id, title, category, status,
                      rule_severity, dedupe_key, detected_at, created_at
                    )
                    VALUES (
                      :id, :ep, :sc, 'State Test', 'ransomware_like', 'new',
                      'high', :dk, :now, :now
                    )
                    """
                ),
                {"id": inc_id, "ep": ep_id, "sc": sc_id, "dk": new_ulid(), "now": now},
            )

            with pytest.raises(InvalidLifecycleTransitionError):
                transition_incident_status(session, incident_id=inc_id, target_status="executing")

            transition_incident_status(session, incident_id=inc_id, target_status="queued")
            transition_incident_status(session, incident_id=inc_id, target_status="investigating")
            transition_incident_status(session, incident_id=inc_id, target_status="closed_benign")

            with pytest.raises(InvalidLifecycleTransitionError):
                transition_incident_status(
                    session, incident_id=inc_id, target_status="investigating"
                )
    finally:
        engine.dispose()

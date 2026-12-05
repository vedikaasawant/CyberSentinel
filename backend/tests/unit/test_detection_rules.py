from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.detect.engine import check_all_heartbeat_gaps, evaluate_events
from backend.app.detect.rules.base import StoredEventView
from backend.app.settings import Settings


def _seed_endpoint(session, ep_id: str, ts: str, *, hb_interval: int = 5) -> str:  # type: ignore[no-untyped-def]
    scope_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO endpoints (
              id, hostname, sandbox_root, status, heartbeat_interval_s,
              last_heartbeat_at, last_seq, created_at
            )
            VALUES (
              :id, 'test-host', 'C:/CyberSentinelLab/sandbox', 'online', :hb, :ts, 0, :ts
            )
            """
        ),
        {"id": ep_id, "hb": hb_interval, "ts": ts},
    )
    session.execute(
        text(
            "INSERT INTO protected_scopes (id, endpoint_id, rel_path, label) "
            "VALUES (:sid, :eid, '.', 'Sandbox')"
        ),
        {"sid": scope_id, "eid": ep_id},
    )
    return scope_id


def _insert_events(
    session,  # type: ignore[no-untyped-def]
    ep_id: str,
    specs: list[tuple[str, str, dict[str, object]]],
) -> list[StoredEventView]:
    out: list[StoredEventView] = []
    for idx, (ts, ev_type, payload) in enumerate(specs, start=1):
        res = session.execute(
            text(
                """
                INSERT INTO telemetry_events (
                  endpoint_id, seq, ts, received_at, type, payload_json, payload_sha256, tainted
                )
                VALUES (:ep, :seq, :ts, :ts, :t, :pj, :ps, 0)
                """
            ),
            {"ep": ep_id, "seq": idx, "ts": ts, "t": ev_type, "pj": json.dumps(payload), "ps": "h"},
        )
        out.append(
            StoredEventView(
                id=int(res.lastrowid),  # type: ignore[arg-type]
                endpoint_id=ep_id,
                seq=idx,
                ts=ts,
                type=ev_type,
                payload=payload,
                tainted=False,
            )
        )
    return out


def test_rules_r1_r2_r3_r4_positive_and_negative(test_settings: Settings) -> None:
    """Verify R1-R4 thresholds, compressed container exemption, and canary detection."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        base_dt = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
        ep_id = new_ulid()
        with db_transaction(factory) as session:
            _seed_endpoint(session, ep_id, format_utc_iso(base_dt))
            # Negative: 7 modifies (<8), 4 renames (<5), 3 compressed pdf/docx high-entropy (exempt)
            specs: list[tuple[str, str, dict[str, object]]] = []
            for i in range(7):
                specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(seconds=i * 0.5)),
                        "file_modify",
                        {
                            "rel_path_untrusted": f"doc_{i}.txt",
                            "entropy_before": 4.2,
                            "entropy_after": 4.3,
                            "ftype": "txt",
                        },
                    )
                )
            for i in range(4):
                specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(seconds=i * 0.5)),
                        "file_rename",
                        {
                            "old_rel_path_untrusted": f"c_{i}.pdf",
                            "new_rel_path_untrusted": f"c_{i}.pdf.locked",
                            "entropy_before": 7.5,
                            "entropy_after": 7.9,
                            "ftype": "pdf",
                        },
                    )
                )
            views = _insert_events(session, ep_id, specs)
            dets = evaluate_events(
                session,
                endpoint_id=ep_id,
                sandbox_root="C:/CyberSentinelLab/sandbox",
                new_events=views,
            )
            assert dets == []

        # Positive burst in a new endpoint
        ep2 = new_ulid()
        with db_transaction(factory) as session:
            _seed_endpoint(session, ep2, format_utc_iso(base_dt))
            pos_specs: list[tuple[str, str, dict[str, object]]] = []
            for i in range(8):
                pos_specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(milliseconds=i * 200)),
                        "file_modify",
                        {
                            "rel_path_untrusted": f"note_{i}.txt",
                            "entropy_before": 4.3,
                            "entropy_after": 7.9,
                            "ftype": "txt",
                        },
                    )
                )
            for i in range(5):
                pos_specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(seconds=2, milliseconds=i * 100)),
                        "file_rename",
                        {
                            "old_rel_path_untrusted": f"note_{i}.txt",
                            "new_rel_path_untrusted": f"note_{i}.txt.locked",
                            "entropy_before": 4.3,
                            "entropy_after": 7.9,
                            "ftype": "txt",
                        },
                    )
                )
            pos_specs.append(
                (
                    format_utc_iso(base_dt + timedelta(seconds=3)),
                    "file_modify",
                    {"rel_path_untrusted": "finance/.canary_anchor.txt", "ftype": "txt"},
                )
            )
            views2 = _insert_events(session, ep2, pos_specs)
            dets2 = evaluate_events(
                session,
                endpoint_id=ep2,
                sandbox_root="C:/CyberSentinelLab/sandbox",
                new_events=views2,
            )
            fired = {d.rule_id for d in dets2}
            assert fired == {"R1", "R2", "R3", "R4"}
    finally:
        engine.dispose()


def test_rules_r5_r6_r7_r8_and_benign_suppression(test_settings: Settings) -> None:
    """Verify R5-R8 positive/negative cases and S08-S10 benign suppression."""
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    try:
        factory = create_session_factory(engine)
        base_dt = datetime(2026, 12, 5, 11, 0, 0, tzinfo=UTC)
        ep_id = new_ulid()
        with db_transaction(factory) as session:
            _seed_endpoint(session, ep_id, format_utc_iso(base_dt), hb_interval=5)
            specs: list[tuple[str, str, dict[str, object]]] = [
                # R5 recovery inhibition match
                (
                    format_utc_iso(base_dt + timedelta(seconds=1)),
                    "process_start",
                    {
                        "name_untrusted": "cmd.exe",
                        "cmdline_untrusted": "cmd /c vssadmin delete shadows /all",
                        "cwd_untrusted": "C:/CyberSentinelLab/sandbox",
                    },
                ),
                # R6 backup failure
                (
                    format_utc_iso(base_dt + timedelta(seconds=2)),
                    "backup_event",
                    {"status": "failed", "scope_id": "s1"},
                ),
                # R8 encoded script host inside sandbox
                (
                    format_utc_iso(base_dt + timedelta(seconds=3)),
                    "process_start",
                    {
                        "name_untrusted": "powershell.exe",
                        "cmdline_untrusted": "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                        "cwd_untrusted": "C:/CyberSentinelLab/sandbox",
                    },
                ),
                # Benign process outside sandbox -> should NOT trigger R8
                (
                    format_utc_iso(base_dt + timedelta(seconds=4)),
                    "process_start",
                    {
                        "name_untrusted": "powershell.exe",
                        "cmdline_untrusted": "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
                        "cwd_untrusted": "C:/Users/Other",
                    },
                ),
            ]
            views = _insert_events(session, ep_id, specs)
            dets = evaluate_events(
                session,
                endpoint_id=ep_id,
                sandbox_root="C:/CyberSentinelLab/sandbox",
                new_events=views,
            )
            assert {d.rule_id for d in dets} == {"R5", "R6", "R8"}

        # R7 heartbeat gap: 14s -> none; 16s -> R7 fires and endpoint turns offline
        with db_transaction(factory) as session:
            assert check_all_heartbeat_gaps(session, now=base_dt + timedelta(seconds=14)) == []
            r7_dets = check_all_heartbeat_gaps(session, now=base_dt + timedelta(seconds=16))
            assert [d.rule_id for d in r7_dets] == ["R7"]
            status = session.execute(
                text("SELECT status FROM endpoints WHERE id = :id"), {"id": ep_id}
            ).scalar()
            assert status == "offline"

        # Benign S08 (20 paced text edits, <8 per 10s), S09 (30 creates), S10 (backup ok) -> 0 rules
        ep_benign = new_ulid()
        with db_transaction(factory) as session:
            _seed_endpoint(session, ep_benign, format_utc_iso(base_dt))
            benign_specs: list[tuple[str, str, dict[str, object]]] = []
            for i in range(20):
                benign_specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(seconds=i * 2)),
                        "file_modify",
                        {
                            "rel_path_untrusted": f"text_{i}.txt",
                            "entropy_before": 4.4,
                            "entropy_after": 4.45,
                            "ftype": "txt",
                        },
                    )
                )
            for i in range(30):
                benign_specs.append(
                    (
                        format_utc_iso(base_dt + timedelta(seconds=50)),
                        "file_create",
                        {
                            "rel_path_untrusted": f"new_{i}.txt",
                            "entropy_after": 4.3,
                            "ftype": "txt",
                        },
                    )
                )
            benign_specs.append(
                (
                    format_utc_iso(base_dt + timedelta(seconds=55)),
                    "backup_event",
                    {"status": "success"},
                )
            )
            views_b = _insert_events(session, ep_benign, benign_specs)
            dets_b = evaluate_events(
                session,
                endpoint_id=ep_benign,
                sandbox_root="C:/CyberSentinelLab/sandbox",
                new_events=views_b,
            )
            assert dets_b == []
    finally:
        engine.dispose()

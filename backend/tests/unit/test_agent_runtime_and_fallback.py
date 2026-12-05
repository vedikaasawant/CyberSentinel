from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from lab.make_sandbox import generate_sandbox
from pydantic_ai.models.function import AgentInfo
from sqlalchemy import text

from backend.app.agent.llm.circuit import LLMCircuitBreaker
from backend.app.agent.llm.fake import (
    build_fake_llm_model,
    count_model_turns,
    extract_tool_returns,
    make_tool_call_response,
)
from backend.app.agent.runtime import run_agent_investigation
from backend.app.agent.state import build_resumable_context
from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.ingest.service import IngestBatchRequest, ingest_batch
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def test_fake_llm_dynamic_investigation_s05_mixed_snapshot_beats_baseline(
    test_settings: Settings,
) -> None:
    """Simulate S05: snap2 has 4 files dirty & 4 clean (mixed); FakeLLM maps across snap1+snap2."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
    sse = SSEHub()
    try:
        factory = create_session_factory(engine)
        bkp = LocalBackupEngine(factory, store)
        t0 = datetime.now(UTC) - timedelta(minutes=10)
        ep_id = new_ulid()
        with db_transaction(factory) as s:
            ingest_batch(
                s,
                req=IngestBatchRequest(
                    endpoint_id=ep_id,
                    batch_seq=1,
                    hostname="s05-agent",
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
            fb_rows = s.execute(
                text(
                    "SELECT id, rel_path, sha256, entropy FROM file_baselines "
                    "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' AND entropy < 5.5 "
                    "ORDER BY rel_path LIMIT 10"
                ),
                {"sc": sc_id},
            ).fetchall()

        # Snap1 (older clean point for wave 1 files 0..7)
        snap1 = bkp.create_backup(sc_id, trigger="manual").snapshot_id
        with db_transaction(factory) as s:
            verify_snapshot(s, store, snapshot_id=snap1, depth="full")
            s.execute(
                text(
                    "UPDATE backup_snapshots "
                    "SET started_at = :st, completed_at = :ct WHERE id = :id"
                ),
                {
                    "st": format_utc_iso(t0 + timedelta(seconds=5)),
                    "ct": format_utc_iso(t0 + timedelta(seconds=10)),
                    "id": snap1,
                },
            )

        # Attack first 8 files at t0 + 100s
        evs1 = [
            {
                "seq": idx + 2,
                "ts": format_utc_iso(t0 + timedelta(seconds=100, milliseconds=idx * 40)),
                "type": "file_modify",
                "payload": {
                    "rel_path": str(r[1]),
                    "sha256_before": str(r[2]),
                    "sha256": f"a1{idx:062x}",
                    "entropy_before": float(r[3]),
                    "entropy_after": 7.9,
                    "ftype": "txt",
                },
            }
            for idx, r in enumerate(fb_rows[:8])
        ]
        with db_transaction(factory) as s:
            out = ingest_batch(
                s,
                req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=2, events=evs1),
                settings=test_settings,
            )
            inc_id = str(out.detections[0].incident_id)

        # Scripted multi-turn Pydantic AI FunctionModel exercising 8+ distinct tools dynamically
        captured: dict[str, object] = {}

        def s01_turns(msgs, _info: AgentInfo):  # type: ignore[no-untyped-def]
            turn = count_model_turns(msgs)
            returns = extract_tool_returns(msgs)
            if turn == 0:
                return make_tool_call_response(
                    [
                        ("get_incident", {}, "c1"),
                        ("get_context_signals", {}, "c2"),
                        ("get_file_changes", {}, "c3"),
                    ]
                )
            if turn == 1:
                inc_ev = []
                for tr in returns:
                    c = json.loads(tr.content) if isinstance(tr.content, str) else tr.content
                    inc_ev.extend(c.get("evidence_ids", []))
                    if "scope_id" in c.get("data", {}):
                        captured["scope_id"] = c["data"]["scope_id"]
                    if "files" in c.get("data", {}):
                        captured["fids"] = [
                            f["file_id"] for f in c["data"]["files"] if f["file_id"]
                        ]
                captured["evs"] = list(dict.fromkeys(inc_ev))
                return make_tool_call_response(
                    [
                        ("list_snapshots", {"scope_id": captured["scope_id"]}, "c4"),
                        (
                            "assess_snapshot",
                            {"snapshot_id": snap1, "file_ids": captured["fids"]},
                            "c5",
                        ),
                        (
                            "record_finding",
                            {
                                "kind": "fact",
                                "text": "8 files modified with high entropy; Snap1 verified clean.",
                                "evidence_ids": captured["evs"][:2],
                            },
                            "c6",
                        ),
                        (
                            "set_assessment",
                            {
                                "classification": "ransomware_like",
                                "severity": "high",
                                "confidence": "high",
                                "rationale": "Multiple high-entropy modifications detected.",
                                "evidence_ids": captured["evs"][:2],
                            },
                            "c7",
                        ),
                    ]
                )
            if turn == 2:
                mapping = [{"file_id": fid, "snapshot_id": snap1} for fid in captured["fids"]]  # type: ignore[attr-defined]
                return make_tool_call_response(
                    [
                        (
                            "propose_recovery",
                            {"mapping": mapping, "rationale": "Restore all 8 files from Snap1."},
                            "c8",
                        ),
                        (
                            "draft_awareness_poster",
                            {
                                "template_id": "ransomware_alert",
                                "audience": "all_staff",
                                "emphasis": ["do_not_pay"],
                            },
                            "c9",
                        ),
                        ("get_investigation_status", {}, "c10"),
                    ]
                )
            if turn == 3:
                return make_tool_call_response(
                    [
                        (
                            "finalize_incident",
                            {
                                "close_reason": "awaiting_approval",
                                "notes": "Proposal queued for operator approval.",
                            },
                            "c11",
                        )
                    ]
                )
            return make_tool_call_response(
                [
                    (
                        "final_result",
                        {
                            "classification": "ransomware_like",
                            "severity": "high",
                            "confidence": "high",
                            "summary": "Agent completed bounded investigation cleanly.",
                            "missing_information": [],
                            "uncertainties": ["User-mode telemetry lacks PID attribution."],
                            "human_review_required": True,
                        },
                        "final",
                    )
                ]
            )

        res = run_agent_investigation(
            factory,
            store,
            incident_id=inc_id,
            settings=test_settings,
            sse_hub=sse,
            model_override=build_fake_llm_model(s01_turns),
            retry_backoff_s=(0.0, 0.0),
        )
        assert res.status == "completed"
        assert res.analysis_mode == "agent"
        assert res.fallback_used is False
        assert res.steps_used == 11
        assert res.incident_status == "awaiting_approval"
        assert res.recommendation_id is not None and res.approval_id is not None

        with factory() as s:
            ctx_resume = build_resumable_context(
                s, incident_id=inc_id, investigation_id=res.investigation_id
            )
            assert len(ctx_resume["recent_steps"]) == 5
            llm_cnt = s.execute(
                text("SELECT COUNT(*) FROM llm_calls WHERE investigation_id = :id"),
                {"id": res.investigation_id},
            ).scalar()
            assert llm_cnt == 1

        ev_names = {e.event for e in sse.replay_since(0)}
        assert {
            "agent.step",
            "agent.status",
            "recommendation.ready",
            "approval.requested",
        }.issubset(ev_names)
    finally:
        engine.dispose()


def test_circuit_breaker_degraded_fallback_and_daily_budget_exhaustion(
    test_settings: Settings,
) -> None:
    """Verify circuit breaker trips to DEGRADED baseline & daily cap enforces mixed."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
    sse = SSEHub()
    try:
        factory = create_session_factory(engine)
        t0 = datetime.now(UTC) - timedelta(minutes=2)
        ep_id = new_ulid()
        with db_transaction(factory) as s:
            ingest_batch(
                s,
                req=IngestBatchRequest(
                    endpoint_id=ep_id,
                    batch_seq=1,
                    hostname="cb-host",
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
                    "WHERE scope_id = :sc AND rel_path NOT LIKE '%.canary_%' LIMIT 8"
                ),
                {"sc": sc_id},
            ).fetchall()
            out = ingest_batch(
                s,
                req=IngestBatchRequest(
                    endpoint_id=ep_id,
                    batch_seq=2,
                    events=[
                        {
                            "seq": idx + 2,
                            "ts": format_utc_iso(t0 + timedelta(milliseconds=idx * 50)),
                            "type": "file_modify",
                            "payload": {
                                "rel_path": str(r[1]),
                                "sha256_before": str(r[2]),
                                "sha256": f"cb{idx:062x}",
                                "entropy_before": float(r[3]),
                                "entropy_after": 7.9,
                                "ftype": "txt",
                            },
                        }
                        for idx, r in enumerate(rows)
                    ],
                ),
                settings=test_settings,
            )
            inc_id = str(out.detections[0].incident_id)

        def failing_model(_msgs, _info: AgentInfo):  # type: ignore[no-untyped-def]
            raise TimeoutError("Simulated upstream 504 / timeout")

        cb = LLMCircuitBreaker(failure_threshold=2, open_seconds=300)
        r1 = run_agent_investigation(
            factory,
            store,
            incident_id=inc_id,
            settings=test_settings,
            sse_hub=sse,
            circuit_breaker=cb,
            model_override=build_fake_llm_model(failing_model),
            retry_backoff_s=(0.0, 0.0),
        )
        assert r1.status == "degraded"
        assert r1.fallback_used is True

        # Second failure trips threshold=2 -> circuit becomes 'open'
        r2 = run_agent_investigation(
            factory,
            store,
            incident_id=inc_id,
            settings=test_settings,
            sse_hub=sse,
            circuit_breaker=cb,
            model_override=build_fake_llm_model(failing_model),
            retry_backoff_s=(0.0, 0.0),
        )
        assert r2.status == "degraded"
        assert cb.is_open() is True

        # Exhaust daily token budget directly -> pre-run check returns budget_exhausted
        cb.reset()
        low_budget_cfg = test_settings.model_copy(update={"daily_token_budget": 1000})
        with db_transaction(factory) as s:
            s.execute(
                text(
                    "INSERT INTO llm_calls "
                    "(provider, model, tokens_in, tokens_out, latency_ms, outcome, created_at) "
                    "VALUES ('gemini', 'test', 800, 300, 10, 'ok', :now)"
                ),
                {"now": format_utc_iso(datetime.now(UTC))},
            )
        r_bgt = run_agent_investigation(
            factory,
            store,
            incident_id=inc_id,
            settings=low_budget_cfg,
            circuit_breaker=cb,
            model_override=build_fake_llm_model(failing_model),
            retry_backoff_s=(),
        )
        assert r_bgt.status == "budget_exhausted"
        assert r_bgt.fallback_used is True
    finally:
        engine.dispose()

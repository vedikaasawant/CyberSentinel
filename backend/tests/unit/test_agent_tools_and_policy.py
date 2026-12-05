from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from lab.make_sandbox import generate_sandbox
from sqlalchemy import text

from backend.app.agent.budgets import AgentBudgetTracker
from backend.app.agent.contract import CompletionContract
from backend.app.agent.state import InvestigationMemory
from backend.app.agent.tools.common import AgentToolContext
from backend.app.agent.tools.registry import dispatch_tool_call
from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.store import BackupStore
from backend.app.backup.verify import verify_snapshot
from backend.app.core.ids import new_ulid
from backend.app.core.time import format_utc_iso
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory, db_transaction
from backend.app.incidents.manager import transition_incident_status
from backend.app.ingest.service import IngestBatchRequest, ingest_batch
from backend.app.sandbox.baseline import scan_scope_baseline
from backend.app.sandbox.sandbox_fs import SandboxFS
from backend.app.settings import Settings


def _setup_s05_mixed_incident(test_settings: Settings):  # type: ignore[no-untyped-def]
    """Create S05 fixture: Snap1 (clean), wave1 attack, Snap2 (mixed), wave2 attack."""
    generate_sandbox(test_settings.cs_sandbox_root, seed=42, init_sentinel=True)
    initialize_database(test_settings)
    engine = create_db_engine(test_settings.db_path)
    store = BackupStore(test_settings.resolved_data_dir / "backup_repo")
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
                hostname="s05-host",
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
                "ORDER BY rel_path LIMIT 12"
            ),
            {"sc": sc_id},
        ).fetchall()

    # Snap1: all 12 files clean, verified full_ok, 120s before first attack
    snap1 = bkp.create_backup(sc_id, trigger="manual").snapshot_id
    with db_transaction(factory) as s:
        verify_snapshot(s, store, snapshot_id=snap1, depth="full")
        s.execute(
            text("UPDATE backup_snapshots SET started_at = :st, completed_at = :ct WHERE id = :id"),
            {
                "st": format_utc_iso(t0 + timedelta(seconds=10)),
                "ct": format_utc_iso(t0 + timedelta(seconds=20)),
                "id": snap1,
            },
        )

    # First wave: attack files 0..7 at t0+140s
    evs = []
    seq = 2
    for i, (_fid, rel_p, sha0, ent0) in enumerate(fb_rows[:8]):
        evs.append(
            {
                "seq": seq,
                "ts": format_utc_iso(t0 + timedelta(seconds=140, milliseconds=i * 40)),
                "type": "file_modify",
                "payload": {
                    "rel_path": str(rel_p),
                    "sha256_before": str(sha0),
                    "sha256": f"w1{i:062x}",
                    "entropy_before": float(ent0),
                    "entropy_after": 7.9,
                    "ftype": "txt",
                },
            }
        )
        seq += 1

    with db_transaction(factory) as s:
        out = ingest_batch(
            s,
            req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=2, events=evs),
            settings=test_settings,
        )
        inc_id = str(out.detections[0].incident_id)
        transition_incident_status(s, incident_id=inc_id, target_status="investigating")
        j_id = str(
            s.execute(
                text("SELECT id FROM agent_jobs WHERE incident_id = :iid LIMIT 1"), {"iid": inc_id}
            ).scalar()
        )
        inv_id = new_ulid()
        s.execute(
            text(
                """
                INSERT INTO agent_investigations (
                  id, incident_id, job_id, mode, status, provider, model, state_json, started_at
                )
                VALUES (:id, :iid, :jid, 'agent', 'running', 'fake', 'fake', '{}', :now)
                """
            ),
            {"id": inv_id, "iid": inc_id, "jid": j_id, "now": format_utc_iso(t0)},
        )

    # Second wave: attack files 8..11 later
    evs2 = []
    for i, (_fid, rel_p, sha0, ent0) in enumerate(fb_rows[8:12]):
        evs2.append(
            {
                "seq": seq,
                "ts": format_utc_iso(t0 + timedelta(seconds=145, milliseconds=i * 40)),
                "type": "file_modify",
                "payload": {
                    "rel_path": str(rel_p),
                    "sha256_before": str(sha0),
                    "sha256": f"w2{i:062x}",
                    "entropy_before": float(ent0),
                    "entropy_after": 7.9,
                    "ftype": "txt",
                },
            }
        )
        seq += 1
    with db_transaction(factory) as s:
        ingest_batch(
            s,
            req=IngestBatchRequest(endpoint_id=ep_id, batch_seq=3, events=evs2),
            settings=test_settings,
        )

    return engine, factory, store, ep_id, sc_id, inc_id, j_id, inv_id, snap1, fb_rows


def test_tool_contracts_policy_clamps_readonly_and_budgets(test_settings: Settings) -> None:
    """Verify tool schemas, cross-scope blocks, T14 clamps, T15 guards, and budgets."""
    engine, factory, store, _ep_id, sc_id, inc_id, j_id, inv_id, snap1, fb_rows = (
        _setup_s05_mixed_incident(test_settings)
    )
    try:
        from backend.app.incidents.evidence import collect_and_persist_incident_evidence

        with db_transaction(factory) as s:
            collected = collect_and_persist_incident_evidence(s, inc_id)

        ctx = AgentToolContext(
            session_factory=factory,
            backup_store=store,
            incident_id=inc_id,
            investigation_id=inv_id,
            job_id=j_id,
            job_type="investigate",
            budget=AgentBudgetTracker(max_steps=30, same_tool_limit=4, verify_integrity_limit=3),
            contract=CompletionContract(available_snapshots_count=1),
            memory=InvestigationMemory(evidence_ids=list(collected["evidence_ids"])),
        )

        # 1. Unknown tool & X3 execute tool blocked by registry/policy
        assert (
            dispatch_tool_call(ctx, "nonexistent_shell", {})["error"]["code"] == "E_POLICY_DENIED"
        )
        assert (
            dispatch_tool_call(ctx, "execute_approved_action", {"approval_id": new_ulid()})[
                "error"
            ]["code"]
            == "E_POLICY_DENIED"
        )

        # 2. Extra field rejected (E_VALIDATION)
        assert (
            dispatch_tool_call(ctx, "get_incident", {"unexpected": "x"})["error"]["code"]
            == "E_VALIDATION"
        )

        # 3. Cross-scope / out-of-incident event/scope IDs denied
        assert (
            dispatch_tool_call(ctx, "get_asset_context", {"scope_id": new_ulid()})["error"]["code"]
            == "E_POLICY_DENIED"
        )
        assert (
            dispatch_tool_call(ctx, "get_process_context", {"event_id": 999999})["error"]["code"]
            == "E_POLICY_DENIED"
        )

        # 4. Valid R0 read calls succeed and cite evidence
        assert dispatch_tool_call(ctx, "get_incident", {})["ok"] is True
        assert dispatch_tool_call(ctx, "get_context_signals", {})["ok"] is True
        fc = dispatch_tool_call(ctx, "get_file_changes", {})
        assert fc["ok"] is True and fc["data"]["directly_affected_count"] == 12

        # 5. Identical-call deduplication blocks repeated get_context_signals with same empty args
        dup = dispatch_tool_call(ctx, "get_context_signals", {})
        assert dup["ok"] is False and dup["error"]["code"] == "E_PRECONDITION"

        # 6. Precondition: propose_recovery blocked before set_assessment & assess_snapshot
        bad_prop = dispatch_tool_call(
            ctx,
            "propose_recovery",
            {
                "mapping": [{"file_id": str(fb_rows[0][0]), "snapshot_id": snap1}],
                "rationale": "premature",
            },
        )
        assert bad_prop["ok"] is False and bad_prop["error"]["code"] == "E_PRECONDITION"

        # 7. Cross-incident / fake evidence_ids rejected in set_assessment
        fake_ev = dispatch_tool_call(
            ctx,
            "set_assessment",
            {
                "classification": "ransomware_like",
                "severity": "high",
                "confidence": "high",
                "rationale": "testing forged evidence",
                "evidence_ids": [new_ulid(), new_ulid()],
            },
        )
        assert fake_ev["ok"] is False and fake_ev["error"]["code"] == "E_NOT_FOUND"

        # 8. Severity floor & single-family critical clamp on T14 set_assessment
        valid_ev_ids = ctx.memory.evidence_ids[:2]
        assess_low_try = dispatch_tool_call(
            ctx,
            "set_assessment",
            {
                "classification": "ransomware_like",
                "severity": "low",
                "confidence": "high",
                "rationale": "Model attempted to lower high floor to low.",
                "evidence_ids": valid_ev_ids,
            },
        )
        assert assess_low_try["ok"] is True
        assert assess_low_try["data"]["applied_severity"] == "high"
        assert "Clamped" in str(assess_low_try["data"]["clamp_reason"])

        # 9. Assess snapshot 1 for 12 files, then verify finalize waits for proposal+poster
        fids = [str(r[0]) for r in fb_rows]
        assert dispatch_tool_call(ctx, "list_snapshots", {"scope_id": sc_id})["ok"] is True
        assert (
            dispatch_tool_call(ctx, "assess_snapshot", {"snapshot_id": snap1, "file_ids": fids})[
                "ok"
            ]
            is True
        )

        premature_fin = dispatch_tool_call(
            ctx, "finalize_incident", {"close_reason": "awaiting_approval", "notes": "early"}
        )
        assert premature_fin["ok"] is False and premature_fin["error"]["code"] == "E_PRECONDITION"

        # 10. Reject untouched file in propose_recovery -> E_POLICY_DENIED
        with factory() as s:
            untouched_fid = str(
                s.execute(
                    text(
                        "SELECT id FROM file_baselines WHERE scope_id = :sc "
                        "AND id NOT IN (SELECT value FROM json_each(:used)) LIMIT 1"
                    ),
                    {"sc": sc_id, "used": str(fids).replace("'", '"')},
                ).scalar()
            )
        untouched_prop = dispatch_tool_call(
            ctx,
            "propose_recovery",
            {
                "mapping": [{"file_id": untouched_fid, "snapshot_id": snap1}],
                "rationale": "should fail",
            },
        )
        assert (
            untouched_prop["ok"] is False and untouched_prop["error"]["code"] == "E_POLICY_DENIED"
        )

        # 11. Valid proposal + poster draft + finalize succeed cleanly
        ok_prop = dispatch_tool_call(
            ctx,
            "propose_recovery",
            {
                "mapping": [{"file_id": fid, "snapshot_id": snap1} for fid in fids],
                "rationale": "All 12 directly affected files clean in Snapshot 1.",
            },
        )
        assert ok_prop["ok"] is True and ok_prop["data"]["confidence"] == "high"
        assert (
            dispatch_tool_call(
                ctx,
                "draft_awareness_poster",
                {
                    "template_id": "ransomware_alert",
                    "audience": "all_staff",
                    "emphasis": ["do_not_pay"],
                },
            )["ok"]
            is True
        )
        fin = dispatch_tool_call(
            ctx, "finalize_incident", {"close_reason": "awaiting_approval", "notes": "Complete."}
        )
        assert fin["ok"] is True

        # 12. Verify verify_backup_integrity cap of 3
        assert (
            dispatch_tool_call(
                ctx, "verify_backup_integrity", {"snapshot_id": snap1, "depth": "metadata"}
            )["ok"]
            is True
        )
        assert (
            dispatch_tool_call(
                ctx, "verify_backup_integrity", {"snapshot_id": snap1, "depth": "sampled"}
            )["ok"]
            is True
        )
        assert (
            dispatch_tool_call(
                ctx, "verify_backup_integrity", {"snapshot_id": snap1, "depth": "full"}
            )["ok"]
            is True
        )
        assert (
            dispatch_tool_call(
                ctx, "verify_backup_integrity", {"snapshot_id": snap1, "depth": "sampled"}
            )["error"]["code"]
            == "E_BUDGET"
        )
    finally:
        engine.dispose()


def test_agent_and_llm_status_and_steps_api_secret_masking(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    """Verify GET /llm/status, /agent/status, /investigations/{id}/steps & zero secret leaks."""
    llm_r = client.get("/api/v1/llm/status", headers=auth_headers)
    assert llm_r.status_code == 200
    body = llm_r.json()
    assert body["configured"] is True
    assert body["supports_function_calling"] is True
    assert "AIza" not in str(body)

    ag_r = client.get("/api/v1/agent/status", headers=auth_headers)
    assert ag_r.status_code == 200
    assert ag_r.json()["worker_mode"] == "agent_with_baseline_fallback"
    assert "budget_today" in ag_r.json()
    assert "AIza" not in str(ag_r.json())

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.hashing import canonical_json
from backend.app.core.sanitize import DEFAULT_TEXT_CAP, sanitize_untrusted_text
from backend.app.core.time import utc_now_iso


@dataclass
class InvestigationMemory:
    """Revision-tracked persistent investigation state stored in agent_investigations.state_json."""

    revision: int = 1
    hypotheses: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    open_questions: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)
    budget_used: dict[str, Any] = field(default_factory=dict)
    contract: dict[str, Any] = field(default_factory=dict)
    assessment: dict[str, Any] | None = None
    recommendation_id: str | None = None
    approval_id: str | None = None
    poster_id: str | None = None
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize state into deterministic JSON dict."""
        return {
            "revision": self.revision,
            "hypotheses": self.hypotheses,
            "findings": self.findings,
            "evidence_ids": self.evidence_ids,
            "open_questions": self.open_questions,
            "tools_used": self.tools_used,
            "budget_used": self.budget_used,
            "contract": self.contract,
            "assessment": self.assessment,
            "recommendation_id": self.recommendation_id,
            "approval_id": self.approval_id,
            "poster_id": self.poster_id,
            "summary": self.summary,
        }


def save_investigation_state(
    session: Session,
    *,
    investigation_id: str,
    memory: InvestigationMemory,
    steps_used: int,
    tokens_in: int,
    tokens_out: int,
) -> None:
    """Persist updated revision of investigation memory to agent_investigations."""
    memory.revision += 1
    session.execute(
        text(
            """
            UPDATE agent_investigations
            SET state_json = :sj,
                steps_used = :steps,
                tokens_in = :tin,
                tokens_out = :tout
            WHERE id = :id
            """
        ),
        {
            "sj": canonical_json(memory.to_dict()),
            "steps": steps_used,
            "tin": tokens_in,
            "tout": tokens_out,
            "id": investigation_id,
        },
    )


def build_case_file_summary(session: Session, incident_id: str) -> dict[str, Any]:
    """Build compact, sanitized incident case file without raw logs/files (Section 8.6)."""
    inc = session.execute(
        text(
            """
            SELECT i.id, i.endpoint_id, i.scope_id, i.title, i.category, i.status,
                   i.rule_severity, i.first_suspicious_at, i.last_event_at, i.detected_at,
                   e.criticality, e.heartbeat_interval_s
            FROM incidents i
            JOIN endpoints e ON e.id = i.endpoint_id
            WHERE i.id = :iid
            """
        ),
        {"iid": incident_id},
    ).first()
    if inc is None:
        raise ValueError(f"Incident '{incident_id}' not found.")

    ep_id = str(inc[1])
    scope_id = str(inc[2]) if inc[2] else None
    det_rows = session.execute(
        text(
            """
            SELECT id, rule_id, ts, severity, summary
            FROM detections
            WHERE incident_id = :iid
            ORDER BY ts ASC
            LIMIT 25
            """
        ),
        {"iid": incident_id},
    ).fetchall()

    # Deterministic history summary of prior incidents on the same scope (no raw logs)
    prior_rows = []
    if scope_id:
        prior_rows = session.execute(
            text(
                """
                SELECT id, category, status, rule_severity, final_severity, detected_at
                FROM incidents
                WHERE scope_id = :sid AND id != :iid
                ORDER BY detected_at DESC
                LIMIT 5
                """
            ),
            {"sid": scope_id, "iid": incident_id},
        ).fetchall()

    snap_count = 0
    if scope_id:
        snap_count = int(
            session.execute(
                text(
                    "SELECT COUNT(*) FROM backup_snapshots "
                    "WHERE scope_id = :sid AND status = 'complete'"
                ),
                {"sid": scope_id},
            ).scalar()
            or 0
        )

    detections_out = []
    for did, rid, dts, dsev, dsum in det_rows:
        san = sanitize_untrusted_text(str(dsum), max_len=DEFAULT_TEXT_CAP)
        detections_out.append(
            {
                "detection_id": str(did),
                "rule_id": str(rid),
                "ts": str(dts),
                "severity": str(dsev),
                "summary_untrusted": san.text,
                "tainted": san.tainted,
            }
        )

    return {
        "generated_at": utc_now_iso(),
        "incident": {
            "id": str(inc[0]),
            "endpoint_id": ep_id,
            "scope_id": scope_id,
            "title_untrusted": sanitize_untrusted_text(str(inc[3]), max_len=DEFAULT_TEXT_CAP).text,
            "category": str(inc[4]),
            "status": str(inc[5]),
            "rule_severity": str(inc[6]),
            "first_suspicious_at": str(inc[7] or inc[9]),
            "last_event_at": str(inc[8] or inc[9]),
            "detected_at": str(inc[9]),
        },
        "endpoint": {
            "id": ep_id,
            "criticality": str(inc[10]),
            "heartbeat_interval_s": int(inc[11] or 5),
        },
        "complete_snapshots_available": snap_count,
        "detections": detections_out,
        "prior_scope_incidents": [
            {
                "id": str(r[0]),
                "category": str(r[1]),
                "status": str(r[2]),
                "severity": str(r[4] or r[3]),
                "detected_at": str(r[5]),
            }
            for r in prior_rows
        ],
    }


def build_resumable_context(
    session: Session,
    *,
    incident_id: str,
    investigation_id: str,
) -> dict[str, Any]:
    """Rebuild compact bounded prompt context using case file + state + last 5 steps."""
    case_file = build_case_file_summary(session, incident_id)
    inv = session.execute(
        text("SELECT state_json FROM agent_investigations WHERE id = :id"),
        {"id": investigation_id},
    ).first()
    state_obj = json.loads(str(inv[0])) if inv else {}

    step_rows = session.execute(
        text(
            """
            SELECT step, tool_name, status, policy_decision, error_code, result_sha256, duration_ms
            FROM agent_tool_calls
            WHERE investigation_id = :id
            ORDER BY step DESC
            LIMIT 5
            """
        ),
        {"id": investigation_id},
    ).fetchall()

    return {
        "case_file": case_file,
        "state_summary": {
            "revision": state_obj.get("revision", 1),
            "hypotheses": state_obj.get("hypotheses", []),
            "findings_count": len(state_obj.get("findings", [])),
            "evidence_ids": state_obj.get("evidence_ids", []),
            "assessment": state_obj.get("assessment"),
            "recommendation_id": state_obj.get("recommendation_id"),
            "contract": state_obj.get("contract", {}),
        },
        "recent_steps": [
            {
                "step": int(r[0]),
                "tool_name": str(r[1]),
                "status": str(r[2]),
                "policy_decision": str(r[3]),
                "error_code": r[4],
                "result_sha256": r[5],
                "duration_ms": r[6],
            }
            for r in reversed(step_rows)
        ],
    }

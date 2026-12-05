from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.backup.scoring import MANDATORY_UNCERTAINTIES
from backend.app.core.hashing import canonical_json, sha256_bytes
from backend.app.core.ids import new_ulid
from backend.app.core.time import utc_now_iso
from backend.app.incidents.evidence import identify_affected_files


def build_incident_report_facts(session: Session, incident_id: str) -> dict[str, Any]:
    """Assemble strictly database-derived incident report facts (Blueprint Section 10.2 / 14)."""
    inc = session.execute(
        text(
            """
            SELECT id, endpoint_id, scope_id, title, category, status,
                   rule_severity, final_severity, confidence, analysis_mode,
                   first_suspicious_at, last_event_at, detected_at, resolved_at, assessment_json
            FROM incidents
            WHERE id = :iid
            """
        ),
        {"iid": incident_id},
    ).first()
    if inc is None:
        raise ValueError(f"Incident '{incident_id}' not found.")

    det_rows = session.execute(
        text(
            "SELECT id, rule_id, ts, severity, summary "
            "FROM detections WHERE incident_id = :iid ORDER BY ts ASC"
        ),
        {"iid": incident_id},
    ).fetchall()

    ev_rows = session.execute(
        text(
            "SELECT id, kind, source, content_sha256, tainted, created_at "
            "FROM incident_evidence WHERE incident_id = :iid ORDER BY created_at ASC"
        ),
        {"iid": incident_id},
    ).fetchall()

    rec_row = session.execute(
        text(
            """
            SELECT id, status, overall_confidence, plan_hash, rpo_estimate_s,
                   uncertainties_json, created_at
            FROM recovery_recommendations
            WHERE incident_id = :iid
            ORDER BY created_at DESC
            LIMIT 1
            """
        ),
        {"iid": incident_id},
    ).first()

    appr_row = session.execute(
        text(
            """
            SELECT id, kind, status, plan_hash, created_at
            FROM approval_requests
            WHERE incident_id = :iid
            ORDER BY created_at DESC
            LIMIT 1
            """
        ),
        {"iid": incident_id},
    ).first()

    affected = identify_affected_files(session, incident_id)
    assessment = json.loads(str(inc[14])) if inc[14] else None

    facts: dict[str, Any] = {
        "incident": {
            "id": str(inc[0]),
            "endpoint_id": str(inc[1]),
            "scope_id": str(inc[2]) if inc[2] else None,
            "title": str(inc[3]),
            "category": str(inc[4]),
            "status": str(inc[5]),
            "rule_severity": str(inc[6]),
            "final_severity": str(inc[7] or inc[6]),
            "confidence": str(inc[8]) if inc[8] else None,
            "analysis_mode": str(inc[9]),
            "first_suspicious_at": str(inc[10]) if inc[10] else None,
            "last_event_at": str(inc[11]) if inc[11] else None,
            "detected_at": str(inc[12]),
            "resolved_at": str(inc[13]) if inc[13] else None,
        },
        "detections": [
            {
                "id": str(r[0]),
                "rule_id": str(r[1]),
                "ts": str(r[2]),
                "severity": str(r[3]),
                "summary": str(r[4]),
            }
            for r in det_rows
        ],
        "affected_files": {
            "directly_affected_count": affected.directly_affected_count,
            "potentially_affected_count": affected.potentially_affected_count,
            "telemetry_gaps_present": affected.telemetry_gaps_present,
            "items": [
                {
                    "file_id": it.file_id,
                    "rel_path_untrusted": it.rel_path_untrusted,
                    "current_rel_path_untrusted": it.current_rel_path_untrusted,
                    "classification": it.classification,
                    "change_type": it.change_type,
                    "telemetry_incomplete": it.telemetry_incomplete,
                }
                for it in affected.items
            ],
        },
        "evidence": [
            {
                "id": str(r[0]),
                "kind": str(r[1]),
                "source": str(r[2]),
                "sha256": str(r[3]),
                "tainted": bool(r[4]),
                "created_at": str(r[5]),
            }
            for r in ev_rows
        ],
        "recommendation": (
            {
                "id": str(rec_row[0]),
                "status": str(rec_row[1]),
                "overall_confidence": str(rec_row[2]),
                "plan_hash": str(rec_row[3]),
                "rpo_estimate_s": int(rec_row[4]) if rec_row[4] is not None else None,
                "uncertainties": json.loads(str(rec_row[5])),
                "created_at": str(rec_row[6]),
            }
            if rec_row is not None
            else None
        ),
        "latest_approval": (
            {
                "id": str(appr_row[0]),
                "kind": str(appr_row[1]),
                "status": str(appr_row[2]),
                "plan_hash": str(appr_row[3]),
                "created_at": str(appr_row[4]),
            }
            if appr_row is not None
            else None
        ),
        "assessment": assessment,
        "mandatory_uncertainties": list(MANDATORY_UNCERTAINTIES),
    }
    return facts


def render_baseline_report_markdown(facts: dict[str, Any]) -> str:
    """Render deterministic factual markdown narrative strictly from facts JSON."""
    inc = facts["incident"]
    dets = facts["detections"]
    aff = facts["affected_files"]
    rec = facts["recommendation"]

    lines = [
        f"# Incident Report: {inc['title']}",
        "",
        f"- **Incident ID:** `{inc['id']}`",
        f"- **Category:** `{inc['category']}`",
        f"- **Status:** `{inc['status']}`",
        (
            f"- **Rule Severity / Final Severity:** "
            f"`{inc['rule_severity']}` / `{inc['final_severity']}`"
        ),
        f"- **Analysis Mode:** `{inc['analysis_mode']}`",
        f"- **Detected At:** `{inc['detected_at']}`",
        "",
        "## Triggered Detections",
    ]
    for d in dets:
        lines.append(f"- `{d['rule_id']}` ({d['severity']}) at `{d['ts']}` — {d['summary']}")

    lines.extend(
        [
            "",
            "## Affected Files Summary",
            f"- Directly affected files: **{aff['directly_affected_count']}**",
            f"- Potentially affected files: **{aff['potentially_affected_count']}**",
            f"- Telemetry gaps observed: **{aff['telemetry_gaps_present']}**",
            "",
            "## Recovery Recommendation",
        ]
    )
    if rec is not None:
        lines.extend(
            [
                f"- Recommendation ID: `{rec['id']}` (`status={rec['status']}`)",
                f"- Confidence: `{rec['overall_confidence']}`",
                f"- Estimated RPO (s): `{rec['rpo_estimate_s']}`",
                f"- Plan SHA-256: `{rec['plan_hash']}`",
            ]
        )
    else:
        lines.append("- No automatic recovery recommendation generated; human review required.")

    lines.extend(["", "## Explicit Uncertainties & Limitations"])
    for u in facts["mandatory_uncertainties"]:
        lines.append(f"- {u}")
    return "\n".join(lines) + "\n"


def persist_incident_report(
    session: Session,
    *,
    incident_id: str,
    generated_by: str = "baseline",
    status: str = "draft",
) -> tuple[str, str]:
    """Build and persist an immutable-version factual report row in SQLite."""
    facts = build_incident_report_facts(session, incident_id)
    facts_str = canonical_json(facts)
    facts_sha = sha256_bytes(facts_str.encode("utf-8"))
    narrative_md = render_baseline_report_markdown(facts)

    max_ver = session.execute(
        text("SELECT COALESCE(MAX(version), 0) FROM reports WHERE incident_id = :iid"),
        {"iid": incident_id},
    ).scalar()
    next_ver = int(max_ver or 0) + 1
    rep_id = new_ulid()
    session.execute(
        text(
            """
            INSERT INTO reports (
              id, incident_id, version, status, generated_by,
              facts_json, facts_sha256, narrative_md, created_at
            )
            VALUES (
              :id, :iid, :ver, :st, :gb,
              :fj, :fsha, :nmd, :now
            )
            """
        ),
        {
            "id": rep_id,
            "iid": incident_id,
            "ver": next_ver,
            "st": status,
            "gb": generated_by,
            "fj": facts_str,
            "fsha": facts_sha,
            "nmd": narrative_md,
            "now": utc_now_iso(),
        },
    )
    return rep_id, facts_sha

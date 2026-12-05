from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.hashing import canonical_json, sha256_text
from backend.app.core.time import utc_now_iso

GENESIS_HASH = "0" * 64
TAMPER_MODEL_NOTE = (
    "Hash-chained and SQL-trigger-protected (tamper-evident against SQL updates/deletes; "
    "not tamper-proof against direct filesystem modification of the SQLite file)."
)


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Persisted audit log row."""

    id: int
    ts: str
    actor: str
    actor_type: str
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True, slots=True)
class AuditVerificationResult:
    """Result of recomputing the entire audit_logs hash chain."""

    ok: bool
    checked: int
    first_bad_id: int | None
    reason: str | None = None
    tamper_model: str = TAMPER_MODEL_NOTE


def compute_entry_hash(
    *,
    prev_hash: str,
    ts: str,
    actor: str,
    actor_type: str,
    action: str,
    target_type: str | None,
    target_id: str | None,
    details_json: str,
) -> str:
    """Compute SHA-256(prev_hash + canonical entry JSON) per Blueprint Section 13.8."""
    payload = canonical_json(
        {
            "ts": ts,
            "actor": actor,
            "actor_type": actor_type,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "details_json": details_json,
        }
    )
    return sha256_text(prev_hash + payload)


def append_audit_entry(
    session: Session,
    *,
    actor: str,
    actor_type: str,
    action: str,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
    ts: str | None = None,
) -> AuditRecord:
    """Append a hash-chained audit row within the caller's active database transaction."""
    last_row = session.execute(
        text("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1")
    ).first()
    prev_hash = str(last_row[0]) if last_row is not None else GENESIS_HASH

    timestamp = ts or utc_now_iso()
    details_dict = details or {}
    details_json = canonical_json(details_dict)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        ts=timestamp,
        actor=actor,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details_json=details_json,
    )

    result = session.execute(
        text(
            """
            INSERT INTO audit_logs (
              ts, actor, actor_type, action, target_type, target_id,
              details_json, prev_hash, entry_hash
            )
            VALUES (
              :ts, :actor, :actor_type, :action, :target_type, :target_id,
              :details_json, :prev_hash, :entry_hash
            )
            """
        ),
        {
            "ts": timestamp,
            "actor": actor,
            "actor_type": actor_type,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "details_json": details_json,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        },
    )
    row_id = int(result.lastrowid)  # type: ignore[arg-type]
    return AuditRecord(
        id=row_id,
        ts=timestamp,
        actor=actor,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details_dict,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def verify_audit_chain(session: Session) -> AuditVerificationResult:
    """Verify every audit_logs entry sequentially from genesis; detect link or hash tampering."""
    rows = session.execute(
        text(
            """
            SELECT id, ts, actor, actor_type, action, target_type, target_id,
                   details_json, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id ASC
            """
        )
    ).fetchall()

    expected_prev = GENESIS_HASH
    checked = 0
    for row in rows:
        checked += 1
        row_id = int(row[0])
        if row[8] != expected_prev:
            return AuditVerificationResult(
                ok=False,
                checked=checked,
                first_bad_id=row_id,
                reason="prev_hash link mismatch",
            )
        recomputed = compute_entry_hash(
            prev_hash=row[8],
            ts=row[1],
            actor=row[2],
            actor_type=row[3],
            action=row[4],
            target_type=row[5],
            target_id=row[6],
            details_json=row[7],
        )
        if row[9] != recomputed:
            return AuditVerificationResult(
                ok=False,
                checked=checked,
                first_bad_id=row_id,
                reason="entry_hash verification mismatch",
            )
        expected_prev = str(row[9])

    return AuditVerificationResult(ok=True, checked=checked, first_bad_id=None)


def parse_details_json(raw: str) -> dict[str, Any]:
    """Decode audit details JSON safely."""
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"value": parsed}
    except json.JSONDecodeError:
        return {"raw": raw}

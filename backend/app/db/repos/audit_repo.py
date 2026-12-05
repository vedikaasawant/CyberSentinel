from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.audit import parse_details_json


def list_audit_entries(
    session: Session,
    *,
    actor_type: str | None = None,
    action: str | None = None,
    since: str | None = None,
    limit: int = 50,
    cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Return paginated audit log rows ordered newest-first with cursor support."""
    clauses: list[str] = []
    params: dict[str, Any] = {"limit_plus_one": limit + 1}

    if actor_type is not None:
        clauses.append("actor_type = :actor_type")
        params["actor_type"] = actor_type
    if action is not None:
        clauses.append("action = :action")
        params["action"] = action
    if since is not None:
        clauses.append("ts >= :since")
        params["since"] = since
    if cursor is not None:
        clauses.append("id < :cursor_id")
        params["cursor_id"] = int(cursor)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = text(
        f"""
        SELECT id, ts, actor, actor_type, action, target_type, target_id,
               details_json, prev_hash, entry_hash
        FROM audit_logs
        {where_sql}
        ORDER BY id DESC
        LIMIT :limit_plus_one
        """
    )
    rows = session.execute(sql, params).fetchall()

    has_more = len(rows) > limit
    page_rows = rows[:limit]
    items = [
        {
            "id": int(r[0]),
            "ts": r[1],
            "actor": r[2],
            "actor_type": r[3],
            "action": r[4],
            "target_type": r[5],
            "target_id": r[6],
            "target": f"{r[5]}:{r[6]}" if r[5] and r[6] else (r[6] or r[5]),
            "details": parse_details_json(r[7]),
            "prev_hash": r[8],
            "entry_hash": r[9],
        }
        for r in page_rows
    ]
    next_cursor = str(items[-1]["id"]) if has_more and items else None
    return items, next_cursor

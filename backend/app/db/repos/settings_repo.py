from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.core.hashing import canonical_json
from backend.app.core.time import utc_now_iso


def get_all_app_settings(session: Session) -> dict[str, dict[str, Any]]:
    """Return all non-secret runtime settings stored in app_settings."""
    rows = session.execute(
        text("SELECT key, value_json, updated_at, updated_by FROM app_settings ORDER BY key ASC")
    ).fetchall()
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        result[str(row[0])] = {
            "value": json.loads(row[1]),
            "updated_at": row[2],
            "updated_by": row[3],
        }
    return result


def upsert_app_setting(
    session: Session,
    *,
    key: str,
    value: Any,
    updated_by: str,
) -> dict[str, Any]:
    """Insert or update a non-secret setting row inside the active transaction."""
    now = utc_now_iso()
    value_json = canonical_json(value)
    session.execute(
        text(
            """
            INSERT INTO app_settings (key, value_json, updated_at, updated_by)
            VALUES (:key, :value_json, :updated_at, :updated_by)
            ON CONFLICT(key) DO UPDATE SET
              value_json = excluded.value_json,
              updated_at = excluded.updated_at,
              updated_by = excluded.updated_by
            """
        ),
        {
            "key": key,
            "value_json": value_json,
            "updated_at": now,
            "updated_by": updated_by,
        },
    )
    return {"key": key, "value": value, "updated_at": now, "updated_by": updated_by}

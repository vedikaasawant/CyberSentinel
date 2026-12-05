from __future__ import annotations

from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def list_recipients(session: Session, *, active_only: bool = True) -> list[dict[str, Any]]:
    """Return seeded synthetic awareness recipients."""
    where_sql = "WHERE active = 1" if active_only else ""
    rows = session.execute(
        text(f"SELECT id, display_name, role, active FROM recipients {where_sql} ORDER BY id ASC")
    ).fetchall()
    return [
        {
            "id": r[0],
            "display_name": r[1],
            "role": r[2],
            "active": bool(r[3]),
        }
        for r in rows
    ]

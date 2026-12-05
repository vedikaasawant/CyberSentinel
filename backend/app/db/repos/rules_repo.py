from __future__ import annotations

import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def list_detection_rules(session: Session) -> list[dict[str, Any]]:
    """Return all detection rules ordered by rule ID."""
    rows = session.execute(
        text(
            """
            SELECT id, name, family, severity_floor, mitre_technique,
                   params_json, enabled, version, updated_at
            FROM detection_rules
            ORDER BY id ASC
            """
        )
    ).fetchall()
    return [
        {
            "id": r[0],
            "name": r[1],
            "family": r[2],
            "severity_floor": r[3],
            "mitre_technique": r[4],
            "params": json.loads(r[5]),
            "enabled": bool(r[6]),
            "version": int(r[7]),
            "updated_at": r[8],
        }
        for r in rows
    ]

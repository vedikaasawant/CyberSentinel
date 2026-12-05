from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Typed detection rule configuration loaded from detection_rules."""

    id: str
    name: str
    family: str
    severity_floor: str
    mitre_technique: str | None
    params: dict[str, Any]
    enabled: bool
    version: int


@dataclass(frozen=True, slots=True)
class StoredEventView:
    """Normalized telemetry event row passed to deterministic rule evaluators."""

    id: int
    endpoint_id: str
    seq: int
    ts: str
    type: str
    payload: dict[str, Any]
    tainted: bool


@dataclass(frozen=True, slots=True)
class DetectionCandidate:
    """Deterministic detection output emitted by a rule before persistence."""

    rule_id: str
    endpoint_id: str
    ts: str
    severity: str
    summary: str
    event_ids: tuple[int, ...]
    dedupe_key: str


def load_enabled_rules(session: Session) -> dict[str, RuleConfig]:
    """Load all enabled detection rules from SQLite."""
    rows = session.execute(
        text(
            """
            SELECT id, name, family, severity_floor, mitre_technique, params_json, enabled, version
            FROM detection_rules
            WHERE enabled = 1
            """
        )
    ).fetchall()
    return {
        str(r[0]): RuleConfig(
            id=str(r[0]),
            name=str(r[1]),
            family=str(r[2]),
            severity_floor=str(r[3]),
            mitre_technique=str(r[4]) if r[4] else None,
            params=json.loads(r[5]),
            enabled=bool(r[6]),
            version=int(r[7]),
        )
        for r in rows
    }

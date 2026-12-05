from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import Field, field_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.api.models import StrictModel
from backend.app.core.hashing import canonical_json, canonical_sha256
from backend.app.core.ids import is_valid_ulid, new_ulid
from backend.app.core.sanitize import (
    CMDLINE_TEXT_CAP,
    DEFAULT_TEXT_CAP,
    sanitize_untrusted_text,
)
from backend.app.core.time import parse_utc_iso, utc_now_iso
from backend.app.detect.engine import PersistedDetection, evaluate_events
from backend.app.detect.rules.base import StoredEventView
from backend.app.settings import Settings

ALLOWED_EVENT_TYPES = (
    "process_start",
    "process_end",
    "file_create",
    "file_modify",
    "file_delete",
    "file_rename",
    "heartbeat",
    "collector_status",
    "backup_event",
    "lab_marker",
)

MAX_EVENT_PAYLOAD_BYTES = 16384


class IngestEventItem(StrictModel):
    """Single telemetry event inside an authenticated collector batch."""

    seq: int = Field(ge=1)
    ts: str
    type: Literal[
        "process_start",
        "process_end",
        "file_create",
        "file_modify",
        "file_delete",
        "file_rename",
        "heartbeat",
        "collector_status",
        "backup_event",
        "lab_marker",
    ]
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ts")
    @classmethod
    def validate_utc_ts(cls, value: str) -> str:
        parse_utc_iso(value)
        return value

    @field_validator("payload")
    @classmethod
    def validate_payload_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_EVENT_PAYLOAD_BYTES:
            raise ValueError(f"Event payload exceeds {MAX_EVENT_PAYLOAD_BYTES} bytes.")
        return value


class IngestBatchRequest(StrictModel):
    """Authenticated collector telemetry batch schema (max 500 events)."""

    endpoint_id: str
    batch_seq: int = Field(ge=1)
    hostname: str | None = Field(default=None, max_length=120)
    os: str | None = Field(default=None, max_length=120)
    collector_version: str | None = Field(default=None, max_length=40)
    sandbox_root: str | None = Field(default=None, max_length=260)
    heartbeat_interval_s: int = Field(default=5, ge=1, le=60)
    events: list[IngestEventItem] = Field(min_length=1, max_length=500)

    @field_validator("endpoint_id")
    @classmethod
    def validate_endpoint_ulid(cls, value: str) -> str:
        if not is_valid_ulid(value):
            raise ValueError("endpoint_id must be a valid ULID.")
        return value


class IngestBatchResponse(StrictModel):
    """Response returned by POST /api/v1/ingest/batch."""

    accepted: int
    duplicates: int
    last_seq: int


@dataclass(frozen=True, slots=True)
class IngestOutcome:
    """Internal result including newly persisted detections for SSE emission."""

    response: IngestBatchResponse
    accepted_types: tuple[str, ...]
    has_heartbeat: bool
    latest_hb_seq: int | None
    detections: tuple[PersistedDetection, ...]


def sanitize_event_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Sanitize untrusted strings in telemetry payload into *_untrusted fields."""
    out: dict[str, Any] = {}
    any_tainted = False

    string_fields = {
        "rel_path": ("rel_path_untrusted", DEFAULT_TEXT_CAP),
        "old_rel_path": ("old_rel_path_untrusted", DEFAULT_TEXT_CAP),
        "new_rel_path": ("new_rel_path_untrusted", DEFAULT_TEXT_CAP),
        "name": ("name_untrusted", DEFAULT_TEXT_CAP),
        "parent_name": ("parent_name_untrusted", DEFAULT_TEXT_CAP),
        "cwd": ("cwd_untrusted", DEFAULT_TEXT_CAP),
        "cmdline": ("cmdline_untrusted", CMDLINE_TEXT_CAP),
        "marker_command": ("marker_command_untrusted", CMDLINE_TEXT_CAP),
        "summary": ("summary_untrusted", DEFAULT_TEXT_CAP),
    }

    for key, value in payload.items():
        if key in string_fields and isinstance(value, str):
            dest_key, cap = string_fields[key]
            res = sanitize_untrusted_text(value, max_len=cap)
            out[dest_key] = res.text
            if res.tainted:
                any_tainted = True
        elif key.endswith("_untrusted") and isinstance(value, str):
            cap = CMDLINE_TEXT_CAP if "cmdline" in key else DEFAULT_TEXT_CAP
            res = sanitize_untrusted_text(value, max_len=cap)
            out[key] = res.text
            if res.tainted:
                any_tainted = True
        elif isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and len(value) > CMDLINE_TEXT_CAP:
                out[key] = value[:CMDLINE_TEXT_CAP]
            else:
                out[key] = value

    out["tainted"] = any_tainted
    return out, any_tainted


def _ensure_endpoint_and_scope(
    session: Session,
    *,
    req: IngestBatchRequest,
    settings: Settings,
    now: str,
) -> tuple[str, int, str]:
    """Ensure endpoint & protected_scope exist; return (scope_id, last_seq, sandbox_root)."""
    row = session.execute(
        text("SELECT last_seq, sandbox_root FROM endpoints WHERE id = :id"),
        {"id": req.endpoint_id},
    ).first()
    sandbox_root = req.sandbox_root or str(settings.cs_sandbox_root)
    hostname = sanitize_untrusted_text(req.hostname or "local-endpoint").text or "local-endpoint"
    os_name = sanitize_untrusted_text(req.os or "Windows").text
    col_ver = sanitize_untrusted_text(req.collector_version or "0.1.0").text

    if row is None:
        session.execute(
            text(
                """
                INSERT INTO endpoints (
                  id, hostname, os, collector_version, sandbox_root,
                  criticality, status, heartbeat_interval_s, last_heartbeat_at, last_seq, created_at
                )
                VALUES (
                  :id, :hostname, :os, :collector_version, :sandbox_root,
                  'medium', 'online', :hb_interval, :hb_at, 0, :created_at
                )
                """
            ),
            {
                "id": req.endpoint_id,
                "hostname": hostname,
                "os": os_name,
                "collector_version": col_ver,
                "sandbox_root": sandbox_root,
                "hb_interval": req.heartbeat_interval_s,
                "hb_at": now,
                "created_at": now,
            },
        )
        current_last_seq = 0
    else:
        current_last_seq = int(row[0])
        sandbox_root = str(row[1])
        session.execute(
            text(
                """
                UPDATE endpoints
                SET status = 'online',
                    collector_version = COALESCE(:col_ver, collector_version),
                    heartbeat_interval_s = :hb_interval
                WHERE id = :id
                """
            ),
            {
                "id": req.endpoint_id,
                "col_ver": col_ver,
                "hb_interval": req.heartbeat_interval_s,
            },
        )

    scope_row = session.execute(
        text(
            "SELECT id FROM protected_scopes WHERE endpoint_id = :ep_id AND rel_path = '.' LIMIT 1"
        ),
        {"ep_id": req.endpoint_id},
    ).first()
    if scope_row is None:
        scope_id = new_ulid()
        session.execute(
            text(
                """
                INSERT INTO protected_scopes (
                  id, endpoint_id, rel_path, label, criticality, backup_enabled
                )
                VALUES (:id, :ep_id, '.', 'Sandbox Root', 'high', 1)
                """
            ),
            {"id": scope_id, "ep_id": req.endpoint_id},
        )
    else:
        scope_id = str(scope_row[0])

    return scope_id, current_last_seq, sandbox_root


def _record_file_change_if_applicable(
    session: Session,
    *,
    scope_id: str,
    event_id: int,
    ev_type: str,
    ts: str,
    payload: dict[str, Any],
) -> None:
    type_map = {
        "file_modify": "modified",
        "file_rename": "renamed",
        "file_create": "created",
        "file_delete": "deleted",
    }
    change_type = type_map.get(ev_type)
    if change_type is None:
        return

    rel_path = str(
        payload.get("old_rel_path_untrusted")
        or payload.get("rel_path_untrusted")
        or payload.get("new_rel_path_untrusted")
        or ""
    )
    if not rel_path:
        return

    fb_row = session.execute(
        text(
            "SELECT id, sha256, entropy FROM file_baselines "
            "WHERE scope_id = :scope_id AND rel_path = :rel_path LIMIT 1"
        ),
        {"scope_id": scope_id, "rel_path": rel_path},
    ).first()
    if fb_row is None:
        return

    session.execute(
        text(
            """
            INSERT INTO file_changes (
              file_id, event_id, ts, change_type,
              old_sha256, new_sha256, old_entropy, new_entropy,
              old_rel_path, new_rel_path
            )
            VALUES (
              :file_id, :event_id, :ts, :change_type,
              :old_sha256, :new_sha256, :old_entropy, :new_entropy,
              :old_rel_path, :new_rel_path
            )
            """
        ),
        {
            "file_id": fb_row[0],
            "event_id": event_id,
            "ts": ts,
            "change_type": change_type,
            "old_sha256": payload.get("sha256_before") or fb_row[1],
            "new_sha256": payload.get("sha256"),
            "old_entropy": payload.get("entropy_before")
            if payload.get("entropy_before") is not None
            else fb_row[2],
            "new_entropy": payload.get("entropy_after"),
            "old_rel_path": payload.get("old_rel_path_untrusted") or rel_path,
            "new_rel_path": payload.get("new_rel_path_untrusted")
            or payload.get("rel_path_untrusted"),
        },
    )


def ingest_batch(
    session: Session,
    *,
    req: IngestBatchRequest,
    settings: Settings,
) -> IngestOutcome:
    """Persist non-duplicate telemetry events transactionally and evaluate rules R1-R8."""
    now = utc_now_iso()
    scope_id, current_last_seq, sandbox_root = _ensure_endpoint_and_scope(
        session, req=req, settings=settings, now=now
    )

    seqs = [ev.seq for ev in req.events]
    placeholders = ", ".join(f":s{i}" for i in range(len(seqs)))
    params = {"ep_id": req.endpoint_id, **{f"s{i}": s for i, s in enumerate(seqs)}}
    existing_seqs = {
        int(r[0])
        for r in session.execute(
            text(
                "SELECT seq FROM telemetry_events "
                f"WHERE endpoint_id = :ep_id AND seq IN ({placeholders})"
            ),
            params,
        ).fetchall()
    }

    accepted_views: list[StoredEventView] = []
    accepted_types: list[str] = []
    duplicates = 0
    max_seq = current_last_seq
    has_heartbeat = False
    latest_hb_seq: int | None = None
    seen_in_batch: set[int] = set()

    for ev in sorted(req.events, key=lambda item: item.seq):
        if ev.seq in existing_seqs or ev.seq in seen_in_batch:
            duplicates += 1
            continue
        seen_in_batch.add(ev.seq)

        sanitized_payload, tainted = sanitize_event_payload(ev.payload)
        payload_json = canonical_json(sanitized_payload)
        payload_sha256 = canonical_sha256(sanitized_payload)

        res = session.execute(
            text(
                """
                INSERT INTO telemetry_events (
                  endpoint_id, seq, ts, received_at, type,
                  payload_json, payload_sha256, tainted
                )
                VALUES (
                  :endpoint_id, :seq, :ts, :received_at, :type,
                  :payload_json, :payload_sha256, :tainted
                )
                """
            ),
            {
                "endpoint_id": req.endpoint_id,
                "seq": ev.seq,
                "ts": ev.ts,
                "received_at": now,
                "type": ev.type,
                "payload_json": payload_json,
                "payload_sha256": payload_sha256,
                "tainted": 1 if tainted else 0,
            },
        )
        event_id = int(res.lastrowid)  # type: ignore[arg-type]
        _record_file_change_if_applicable(
            session,
            scope_id=scope_id,
            event_id=event_id,
            ev_type=ev.type,
            ts=ev.ts,
            payload=sanitized_payload,
        )

        accepted_views.append(
            StoredEventView(
                id=event_id,
                endpoint_id=req.endpoint_id,
                seq=ev.seq,
                ts=ev.ts,
                type=ev.type,
                payload=sanitized_payload,
                tainted=tainted,
            )
        )
        accepted_types.append(ev.type)
        if ev.seq > max_seq:
            max_seq = ev.seq
        if ev.type == "heartbeat":
            has_heartbeat = True
            latest_hb_seq = ev.seq

    if accepted_views:
        update_sql = (
            "UPDATE endpoints SET last_seq = :last_seq, last_heartbeat_at = :hb_at WHERE id = :id"
            if has_heartbeat
            else "UPDATE endpoints SET last_seq = :last_seq WHERE id = :id"
        )
        session.execute(
            text(update_sql),
            {"id": req.endpoint_id, "last_seq": max_seq, "hb_at": now},
        )

    detections = evaluate_events(
        session,
        endpoint_id=req.endpoint_id,
        sandbox_root=sandbox_root,
        new_events=accepted_views,
    )

    return IngestOutcome(
        response=IngestBatchResponse(
            accepted=len(accepted_views),
            duplicates=duplicates,
            last_seq=max_seq,
        ),
        accepted_types=tuple(sorted(set(accepted_types))),
        has_heartbeat=has_heartbeat,
        latest_hb_seq=latest_hb_seq,
        detections=tuple(detections),
    )

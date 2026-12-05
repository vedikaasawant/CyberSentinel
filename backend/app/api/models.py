from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base Pydantic v2 model forbidding unknown extra fields per Section 10.4."""

    model_config = ConfigDict(extra="forbid")


class HealthResponse(StrictModel):
    """Health check response schema."""

    status: str
    version: str
    db_ok: bool
    collector_status: str
    llm_status: str


class SecretStatus(StrictModel):
    """Masked representation of a secret configuration value."""

    configured: bool
    last4: str | None = None


class SettingEntry(StrictModel):
    """Persisted non-secret setting entry."""

    value: Any
    updated_at: str
    updated_by: str


class SettingsResponse(StrictModel):
    """GET /api/v1/settings response payload with secrets masked."""

    runtime: dict[str, Any]
    settings: dict[str, SettingEntry]
    secrets: dict[str, SecretStatus]


class SettingUpdateRequest(StrictModel):
    """PUT /api/v1/settings/{key} request payload."""

    value: Any


class SettingUpdateResponse(StrictModel):
    """PUT /api/v1/settings/{key} response payload."""

    key: str
    value: Any
    updated_at: str
    updated_by: str


class DetectionRuleOut(StrictModel):
    """Detection rule view model."""

    id: str
    name: str
    family: str
    severity_floor: str
    mitre_technique: str | None
    params: dict[str, Any]
    enabled: bool
    version: int
    updated_at: str


class AuditEntryOut(StrictModel):
    """Audit log row exposed by GET /api/v1/audit."""

    id: int
    ts: str
    actor: str
    actor_type: str
    action: str
    target_type: str | None
    target_id: str | None
    target: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditListResponse(StrictModel):
    """Paginated audit log response."""

    items: list[AuditEntryOut]
    next_cursor: str | None = None


class AuditVerifyResponse(StrictModel):
    """Audit chain verification response."""

    ok: bool
    checked: int = Field(ge=0)
    first_bad_id: int | None = None
    reason: str | None = None
    tamper_model: str

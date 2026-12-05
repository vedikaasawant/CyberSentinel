from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from backend.app.api.models import (
    DetectionRuleOut,
    SecretStatus,
    SettingEntry,
    SettingsResponse,
    SettingUpdateRequest,
    SettingUpdateResponse,
)
from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.core.sanitize import strip_control_and_bidi
from backend.app.db.repos.rules_repo import list_detection_rules
from backend.app.db.repos.settings_repo import get_all_app_settings, upsert_app_setting
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["settings"])

_SECRET_KEYS = frozenset({"gemini_api_key", "cs_collector_secret", "api_token"})
_PLACEHOLDER_SECRETS = frozenset({"", "your-gemini-api-key-here", "change-me-generated-at-setup"})


def _mask_secret(raw: str | None) -> SecretStatus:
    """Expose only whether a secret is configured and its last 4 characters."""
    if not raw:
        return SecretStatus(configured=False, last4=None)
    cleaned = raw.strip()
    if cleaned in _PLACEHOLDER_SECRETS:
        return SecretStatus(configured=False, last4=None)
    last4 = cleaned[-4:] if len(cleaned) >= 8 else None
    return SecretStatus(configured=True, last4=last4)


def _validate_setting_value(key: str, value: Any) -> Any:
    """Validate allowed mutable setting keys and value bounds per Section 10.2 & 12.3."""
    if key in _SECRET_KEYS:
        raise AppError(
            status_code=403,
            code="E_SECRET_READONLY",
            message="Secrets live in environment variables only and cannot be modified via API.",
        )

    if key == "analysis_mode":
        if value not in ("agent", "baseline", "auto"):
            raise AppError(
                status_code=422,
                code="E_VALIDATION",
                message="analysis_mode must be 'agent', 'baseline', or 'auto'.",
            )
        return value

    if key == "llm_provider":
        if value not in ("gemini", "ollama", "none"):
            raise AppError(
                status_code=422,
                code="E_VALIDATION",
                message="llm_provider must be 'gemini', 'ollama', or 'none'.",
            )
        return value

    if key == "llm_model":
        if not isinstance(value, str):
            raise AppError(
                status_code=422, code="E_VALIDATION", message="llm_model must be a string."
            )
        cleaned, had_ctrl = strip_control_and_bidi(value)
        if had_ctrl or len(cleaned) > 100:
            raise AppError(
                status_code=422,
                code="E_VALIDATION",
                message="llm_model contains invalid characters or exceeds 100 characters.",
            )
        return cleaned

    int_bounds: dict[str, tuple[int, int]] = {
        "heartbeat_interval_s": (1, 60),
        "backup_interval_s": (30, 86400),
        "verify_interval_s": (30, 86400),
        "approval_expiry_minutes": (5, 240),
    }
    if key in int_bounds:
        lo, hi = int_bounds[key]
        if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
            raise AppError(
                status_code=422,
                code="E_VALIDATION",
                message=f"{key} must be an integer between {lo} and {hi}.",
            )
        return value

    raise AppError(status_code=404, code="E_NOT_FOUND", message=f"Unknown setting key '{key}'.")


@router.get("/settings", response_model=SettingsResponse)
def get_settings_view(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
    session: DbSessionDep,
) -> SettingsResponse:
    """Return non-secret runtime settings and masked secret status indicators."""
    cfg = state.settings
    raw_settings = get_all_app_settings(session)
    entries = {k: SettingEntry(**v) for k, v in raw_settings.items()}

    gemini_val = cfg.gemini_api_key.get_secret_value() if cfg.gemini_api_key else None
    collector_val = cfg.cs_collector_secret.get_secret_value() if cfg.cs_collector_secret else None

    return SettingsResponse(
        runtime={
            "cs_env": cfg.cs_env,
            "cs_bind_host": cfg.cs_bind_host,
            "cs_port": cfg.cs_port,
            "cs_sandbox_root": str(cfg.cs_sandbox_root),
            "lab_mode": cfg.lab_mode,
            "agent_max_steps": cfg.agent_max_steps,
            "agent_max_seconds": cfg.agent_max_seconds,
            "agent_max_tokens_in": cfg.agent_max_tokens_in,
            "daily_token_budget": cfg.daily_token_budget,
        },
        settings=entries,
        secrets={
            "gemini_api_key": _mask_secret(gemini_val),
            "cs_collector_secret": _mask_secret(collector_val),
            "api_token": _mask_secret(state.api_token),
        },
    )


@router.put("/settings/{key}", response_model=SettingUpdateResponse)
def update_setting_value(
    key: str,
    body: SettingUpdateRequest,
    actor: Annotated[str, Depends(require_scope("admin"))],
    state: AppStateDep,
) -> SettingUpdateResponse:
    """Validate and update a mutable non-secret setting with audit logging."""
    validated_val = _validate_setting_value(key, body.value)
    with state.session_factory() as session:
        with session.begin():
            updated = upsert_app_setting(
                session,
                key=key,
                value=validated_val,
                updated_by=actor,
            )
            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="settings.updated",
                target_type="setting",
                target_id=key,
                details={"value": validated_val},
            )

    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return SettingUpdateResponse(**updated)


@router.get("/rules", response_model=list[DetectionRuleOut])
def get_rules(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> list[DetectionRuleOut]:
    """List seeded detection rules R1-R8."""
    return [DetectionRuleOut(**rule) for rule in list_detection_rules(session)]

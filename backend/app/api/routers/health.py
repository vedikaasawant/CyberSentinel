from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.models import HealthResponse
from backend.app.deps import AppState, AppStateDep

router = APIRouter(tags=["health"])


def build_health_payload(state: AppState) -> HealthResponse:
    """Compute real runtime health from SQLite and settings without fake statuses."""
    db_ok = False
    collector_status = "inactive"
    try:
        with state.session_factory() as session:
            ver_count = session.execute(text("SELECT COUNT(*) FROM schema_version")).scalar()
            db_ok = bool(ver_count and int(ver_count) > 0)
            ep_row = session.execute(
                text(
                    "SELECT status FROM endpoints "
                    "ORDER BY COALESCE(last_heartbeat_at, created_at) DESC LIMIT 1"
                )
            ).first()
            if ep_row is not None and ep_row[0]:
                collector_status = str(ep_row[0])
    except SQLAlchemyError:
        db_ok = False

    cfg = state.settings
    llm_status = "configured" if cfg.gemini_configured else "unconfigured"
    if cfg.llm_provider == "none" or cfg.analysis_mode == "baseline":
        llm_status = "disabled"

    return HealthResponse(
        status="ok",
        version=cfg.app_version,
        db_ok=db_ok,
        collector_status=collector_status,
        llm_status=llm_status,
    )


@router.get("/api/v1/health", response_model=HealthResponse)
def api_health(state: AppStateDep) -> HealthResponse:
    """Canonical health check under /api/v1."""
    return build_health_payload(state)


@router.get("/health", response_model=HealthResponse, include_in_schema=False)
def root_health(state: AppStateDep) -> HealthResponse:
    """Root health convenience alias."""
    return build_health_payload(state)

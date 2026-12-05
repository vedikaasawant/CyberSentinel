from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from backend.app.awareness.safety import PosterSafetyError
from backend.app.awareness.service import (
    AwarenessConflictError,
    AwarenessNotFoundError,
    acknowledge_distribution,
    create_campaign,
    create_generated_poster,
    distribute_poster_to_campaign,
    export_poster_artifact,
    get_campaign_detail,
    get_poster_detail,
    get_recipient_inbox,
    list_campaigns,
    list_posters,
    list_recipients,
    mark_distribution_viewed,
    request_poster_publish_approval,
    update_poster_content,
)
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["awareness"])


class GeneratePosterRequest(BaseModel):
    """POST /posters/generate input payload."""

    model_config = ConfigDict(extra="forbid")
    incident_id: str | None = None
    template_id: Literal[
        "ransomware_alert",
        "phishing_attachment",
        "password_security",
        "backup_hygiene",
        "phishing_macro",
        "telemetry_integrity",
        "general_resilience",
    ] = "ransomware_alert"
    audience: Literal["all_staff", "finance", "it", "general"] = "all_staff"
    topic: Literal[
        "ransomware",
        "phishing",
        "password_security",
        "suspicious_attachments",
        "backup_hygiene",
        "general_awareness",
    ] = "ransomware"
    use_ai: bool = True


class PatchPosterRequest(BaseModel):
    """PATCH /posters/{id} editable content payload."""

    model_config = ConfigDict(extra="forbid")
    template_id: (
        Literal[
            "ransomware_alert",
            "phishing_attachment",
            "password_security",
            "backup_hygiene",
        ]
        | None
    ) = None
    audience: Literal["all_staff", "finance", "it", "general"] | None = None
    headline: str | None = Field(default=None, min_length=1, max_length=120)
    what_happened: str | None = Field(default=None, min_length=1, max_length=360)
    warning_signs: list[str] | None = Field(default=None, min_length=1, max_length=5)
    do_list: list[str] | None = Field(default=None, min_length=1, max_length=5)
    micro_action: str | None = Field(default=None, min_length=1, max_length=180)
    contact: str | None = Field(default=None, min_length=1, max_length=100)


class RequestPublishRequest(BaseModel):
    """POST /posters/{id}/request-publish input payload."""

    model_config = ConfigDict(extra="forbid")
    audience: Literal["all_staff", "finance", "it", "general"] | None = None


class CreateCampaignRequest(BaseModel):
    """POST /campaigns input payload."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)
    incident_id: str | None = None


class DistributeCampaignRequest(BaseModel):
    """POST /campaigns/{id}/distribute input payload."""

    model_config = ConfigDict(extra="forbid")
    poster_id: str


class AcknowledgeRequest(BaseModel):
    """POST /distributions/{id}/acknowledge input payload."""

    model_config = ConfigDict(extra="forbid")
    micro_action_choice: str | None = Field(default=None, max_length=120)


@router.get("/posters")
def list_awareness_posters(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    incident_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """List awareness posters with optional incident and status filters."""
    items = list_posters(session, incident_id=incident_id, status=status, limit=limit)
    return {"items": items, "total": len(items)}


@router.post("/posters/generate")
def generate_awareness_poster(
    body: GeneratePosterRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Generate an incident-linked awareness poster draft via Gemini or deterministic fallback."""
    inc_id = body.incident_id
    if inc_id is None:
        with state.session_factory() as s:
            latest = s.execute(
                text("SELECT id FROM incidents ORDER BY detected_at DESC LIMIT 1")
            ).first()
        if latest is None:
            raise AppError(
                status_code=422,
                code="E_PRECONDITION",
                message=(
                    "No incident exists yet; trigger or select an incident "
                    "before generating a poster."
                ),
            )
        inc_id = str(latest[0])
    elif not is_valid_ulid(inc_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid incident_id ULID.")

    try:
        return create_generated_poster(
            state.session_factory,
            incident_id=inc_id,
            template_id=body.template_id,
            audience=body.audience,
            topic=body.topic,
            use_ai=body.use_ai,
            settings=state.settings,
            actor=actor,
            sse_hub=state.sse_hub,
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except PosterSafetyError as exc:
        raise AppError(
            status_code=422, code="E_SAFETY_REJECTED", message=str(exc), details=exc.details
        ) from exc


@router.get("/posters/{poster_id}")
def get_awareness_poster(
    poster_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """Return full poster detail, safety verification, and SVG markup."""
    if not is_valid_ulid(poster_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid poster_id ULID.")
    try:
        return get_poster_detail(session, poster_id)
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc


@router.get("/posters/{poster_id}/export")
def export_awareness_poster(
    poster_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    format: Literal["svg", "html"] = Query(default="svg"),
) -> Response:
    """Download standalone SVG or print-ready HTML/PDF poster file."""
    if not is_valid_ulid(poster_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid poster_id ULID.")
    try:
        payload, media_type = export_poster_artifact(session, poster_id, fmt=format)
        ext = "svg" if format == "svg" else "html"
        fname = f"cybersentinel-poster-{poster_id}.{ext}"
        return Response(
            content=payload,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc


@router.patch("/posters/{poster_id}")
def edit_awareness_poster(
    poster_id: str,
    body: PatchPosterRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Update draft/edited poster fields with safety scanner validation (422 if unsafe)."""
    if not is_valid_ulid(poster_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid poster_id ULID.")
    try:
        return update_poster_content(
            state.session_factory,
            poster_id=poster_id,
            updates=body.model_dump(exclude_none=True),
            actor=actor,
            sse_hub=state.sse_hub,
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except AwarenessConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc
    except PosterSafetyError as exc:
        raise AppError(
            status_code=422, code="E_SAFETY_REJECTED", message=str(exc), details=exc.details
        ) from exc


@router.post("/posters/{poster_id}/request-publish")
def request_publish_awareness_poster(
    poster_id: str,
    body: RequestPublishRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Create a pending publish_poster approval request requiring human authorization."""
    if not is_valid_ulid(poster_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid poster_id ULID.")
    try:
        return request_poster_publish_approval(
            state.session_factory,
            poster_id=poster_id,
            audience=body.audience,
            actor=actor,
            sse_hub=state.sse_hub,
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except AwarenessConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc
    except PosterSafetyError as exc:
        raise AppError(
            status_code=422, code="E_SAFETY_REJECTED", message=str(exc), details=exc.details
        ) from exc


@router.get("/campaigns")
def list_awareness_campaigns(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """List local simulated awareness campaigns and delivery metrics."""
    items = list_campaigns(session)
    return {"items": items, "total": len(items)}


@router.post("/campaigns")
def create_awareness_campaign(
    body: CreateCampaignRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Create a local simulated awareness campaign."""
    if body.incident_id is not None and not is_valid_ulid(body.incident_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid incident_id ULID.")
    return create_campaign(
        state.session_factory, name=body.name, incident_id=body.incident_id, actor=actor
    )


@router.get("/campaigns/{campaign_id}")
def get_awareness_campaign_detail(
    campaign_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """Get campaign detail, simulated deliveries, and acknowledgement metrics."""
    if not is_valid_ulid(campaign_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid campaign_id ULID.")
    try:
        return get_campaign_detail(session, campaign_id)
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc


@router.post("/campaigns/{campaign_id}/distribute")
def distribute_awareness_campaign(
    campaign_id: str,
    body: DistributeCampaignRequest,
    actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Deliver a published poster to simulated local lab recipients."""
    if not is_valid_ulid(campaign_id) or not is_valid_ulid(body.poster_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid campaign or poster ID."
        )
    try:
        return distribute_poster_to_campaign(
            state.session_factory,
            campaign_id=campaign_id,
            poster_id=body.poster_id,
            actor=actor,
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except AwarenessConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc


@router.get("/recipients")
def list_simulated_recipients(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """List simulated local lab recipients."""
    items = list_recipients(session)
    return {"items": items, "total": len(items)}


@router.get("/inbox/{recipient_id}")
def get_simulated_inbox(
    recipient_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """List locally delivered posters in a simulated recipient inbox."""
    if not is_valid_ulid(recipient_id):
        raise AppError(status_code=422, code="E_VALIDATION", message="Invalid recipient_id ULID.")
    items = get_recipient_inbox(session, recipient_id)
    return {"items": items, "total": len(items), "distribution_mode": "local_simulated"}


@router.post("/distributions/{distribution_id}/view")
def record_distribution_view(
    distribution_id: str,
    _actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Record poster view in simulated local inbox."""
    if not is_valid_ulid(distribution_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid distribution_id ULID."
        )
    try:
        return mark_distribution_viewed(state.session_factory, distribution_id=distribution_id)
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc


@router.post("/distributions/{distribution_id}/acknowledge")
def record_distribution_acknowledgement(
    distribution_id: str,
    body: AcknowledgeRequest,
    _actor: Annotated[str, Depends(require_scope("operate"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Record one-time recipient acknowledgement (409 on duplicate)."""
    if not is_valid_ulid(distribution_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid distribution_id ULID."
        )
    try:
        return acknowledge_distribution(
            state.session_factory,
            distribution_id=distribution_id,
            micro_action_choice=body.micro_action_choice,
            sse_hub=state.sse_hub,
        )
    except AwarenessNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except AwarenessConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc

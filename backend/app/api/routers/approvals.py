from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from backend.app.approvals.service import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    ApprovalPlanMismatchError,
    decide_approval,
    expire_stale_approvals,
    get_approval_detail,
    get_restoration_detail,
    list_approvals,
)
from backend.app.core.errors import AppError
from backend.app.core.ids import is_valid_ulid
from backend.app.db.session import db_transaction
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["approvals"])


class ApprovalDecisionRequest(BaseModel):
    """Strict M6 human approval decision payload."""

    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]
    plan_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    restore_mode: Literal["in_place", "side_by_side"] | None = None
    reason: str = Field(min_length=1, max_length=500)


@router.get("/approvals")
def list_approval_requests(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
    status: Literal["pending", "approved", "rejected", "expired", "consumed", "invalidated"]
    | None = Query(default=None),
    kind: Literal["restore", "publish_poster"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    """List approval requests with optional status and kind filters."""
    with db_transaction(state.session_factory) as session:
        expire_stale_approvals(session, sse_hub=state.sse_hub)
        items = list_approvals(session, status=status, kind=kind, limit=limit)
    return {"items": items, "total": len(items)}


@router.get("/approvals/{approval_id}")
def get_approval_request_detail(
    approval_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Return full DB-rendered approval plan, per-file verdicts, and untrusted rationale."""
    if not is_valid_ulid(approval_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid approval_id ULID format."
        )
    try:
        with db_transaction(state.session_factory) as session:
            expire_stale_approvals(session, sse_hub=state.sse_hub)
            return get_approval_detail(session, approval_id)
    except ApprovalNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc


@router.post("/approvals/{approval_id}/decision")
def decide_approval_request(
    approval_id: str,
    body: ApprovalDecisionRequest,
    actor: Annotated[str, Depends(require_scope("approve"))],
    state: AppStateDep,
) -> dict[str, object]:
    """Record human decision and enqueue resume_after_approval (never restores inline)."""
    if not is_valid_ulid(approval_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid approval_id ULID format."
        )
    try:
        return decide_approval(
            state.session_factory,
            approval_id=approval_id,
            decision=body.decision,
            plan_hash=body.plan_hash,
            restore_mode=body.restore_mode,
            reason=body.reason,
            actor=actor,
            sse_hub=state.sse_hub,
        )
    except ApprovalNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc
    except ApprovalConflictError as exc:
        raise AppError(status_code=409, code="E_CONFLICT", message=str(exc)) from exc
    except ApprovalPlanMismatchError as exc:
        raise AppError(status_code=422, code="E_VALIDATION", message=str(exc)) from exc


@router.get("/restorations/{restoration_id}")
def get_restoration_job(
    restoration_id: str,
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
) -> dict[str, object]:
    """Return restoration job execution status, file hashes, RTO, and data-loss window."""
    if not is_valid_ulid(restoration_id):
        raise AppError(
            status_code=422, code="E_VALIDATION", message="Invalid restoration_id ULID format."
        )
    try:
        return get_restoration_detail(session, restoration_id)
    except ApprovalNotFoundError as exc:
        raise AppError(status_code=404, code="E_NOT_FOUND", message=str(exc)) from exc

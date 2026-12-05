from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from backend.app.api.models import AuditEntryOut, AuditListResponse, AuditVerifyResponse
from backend.app.core.audit import append_audit_entry, verify_audit_chain
from backend.app.core.errors import AppError
from backend.app.db.repos.audit_repo import list_audit_entries
from backend.app.deps import AppStateDep, DbSessionDep, require_scope

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

_ALLOWED_ACTOR_TYPES = frozenset({"human", "agent", "system", "collector"})


@router.get("", response_model=AuditListResponse)
def get_audit_log(
    _actor: Annotated[str, Depends(require_scope("read"))],
    session: DbSessionDep,
    actor_type: str | None = Query(default=None),
    action: str | None = Query(default=None, max_length=80),
    since: str | None = Query(default=None, max_length=40),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None),
) -> AuditListResponse:
    """List hash-chained audit entries with filtering and cursor pagination."""
    if actor_type is not None and actor_type not in _ALLOWED_ACTOR_TYPES:
        raise AppError(
            status_code=422,
            code="E_VALIDATION",
            message="actor_type must be one of: human, agent, system, collector.",
        )
    if cursor is not None and not cursor.isdigit():
        raise AppError(
            status_code=422,
            code="E_VALIDATION",
            message="cursor must be a numeric audit row identifier.",
        )

    items, next_cursor = list_audit_entries(
        session,
        actor_type=actor_type,
        action=action,
        since=since,
        limit=limit,
        cursor=cursor,
    )
    return AuditListResponse(
        items=[AuditEntryOut(**item) for item in items],
        next_cursor=next_cursor,
    )


@router.get("/verify", response_model=AuditVerifyResponse)
def verify_audit_log(
    actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
) -> AuditVerifyResponse:
    """Verify the entire audit_logs hash chain and record the verification run."""
    with state.session_factory() as session:
        with session.begin():
            result = verify_audit_chain(session)
            audit_entry = append_audit_entry(
                session,
                actor=actor,
                actor_type="human",
                action="audit.verified" if result.ok else "audit.verify_failed",
                target_type="audit_chain",
                target_id=str(result.first_bad_id) if result.first_bad_id is not None else "ok",
                details={
                    "ok": result.ok,
                    "checked": result.checked,
                    "first_bad_id": result.first_bad_id,
                    "reason": result.reason,
                },
            )

    state.sse_hub.publish(
        "audit.appended",
        {"audit_id": audit_entry.id, "action": audit_entry.action},
    )
    return AuditVerifyResponse(
        ok=result.ok,
        checked=result.checked,
        first_bad_id=result.first_bad_id,
        reason=result.reason,
        tamper_model=result.tamper_model,
    )

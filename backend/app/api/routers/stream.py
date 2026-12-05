from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import StreamingResponse

from backend.app.core.errors import AppError
from backend.app.deps import AppStateDep, require_scope

router = APIRouter(prefix="/api/v1", tags=["stream"])


@router.get("/stream")
async def stream_events(
    _actor: Annotated[str, Depends(require_scope("read"))],
    state: AppStateDep,
    topics: str | None = Query(default=None, max_length=200),
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
) -> StreamingResponse:
    """Stream Server-Sent Events with topic filtering and Last-Event-ID replay."""
    topic_set: frozenset[str] | None = None
    if topics:
        parsed_topics = {part.strip() for part in topics.split(",") if part.strip()}
        if parsed_topics:
            topic_set = frozenset(parsed_topics)

    parsed_last_id: int | None = None
    if last_event_id is not None:
        if not last_event_id.strip().isdigit():
            raise AppError(
                status_code=422,
                code="E_VALIDATION",
                message="Last-Event-ID header must be a positive integer.",
            )
        parsed_last_id = int(last_event_id.strip())

    generator = state.sse_hub.subscribe(topics=topic_set, last_event_id=parsed_last_id)
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )

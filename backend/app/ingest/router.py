from __future__ import annotations

import json
import time
from threading import Lock

from fastapi import APIRouter, Request, Response
from pydantic import ValidationError

from backend.app.core.audit import append_audit_entry
from backend.app.core.errors import AppError
from backend.app.deps import AppStateDep
from backend.app.ingest.hmac_auth import verify_batch_signature
from backend.app.ingest.service import IngestBatchRequest, IngestBatchResponse, ingest_batch

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])

_HB_SSE_LOCK = Lock()
_LAST_HB_SSE_AT: dict[str, float] = {}


def _should_emit_heartbeat_sse(endpoint_id: str) -> bool:
    """Throttle endpoint.heartbeat SSE events to at most 1 per second per endpoint."""
    now = time.monotonic()
    with _HB_SSE_LOCK:
        prev = _LAST_HB_SSE_AT.get(endpoint_id, 0.0)
        if now - prev >= 1.0:
            _LAST_HB_SSE_AT[endpoint_id] = now
            return True
        return False


@router.post("/batch", response_model=IngestBatchResponse)
async def post_ingest_batch(
    request: Request,
    state: AppStateDep,
) -> IngestBatchResponse | Response:
    """Authenticate HMAC-signed collector batch, sanitize, persist, and evaluate rules."""
    raw_body = await request.body()
    sig = request.headers.get("x-cs-signature")
    secret = (
        state.settings.cs_collector_secret.get_secret_value()
        if state.settings.cs_collector_secret is not None
        else None
    )

    if not verify_batch_signature(secret, raw_body, sig):
        with state.session_factory() as session:
            with session.begin():
                audit_entry = append_audit_entry(
                    session,
                    actor="collector",
                    actor_type="collector",
                    action="ingest.auth_failed",
                    target_type="ingest_batch",
                    target_id=None,
                    details={"reason": "invalid_or_missing_hmac_signature"},
                )
        state.sse_hub.publish(
            "audit.appended",
            {"audit_id": audit_entry.id, "action": audit_entry.action},
        )
        # Blueprint Section 10.4: bad signature returns 401 with no body detail
        return Response(status_code=401)

    try:
        parsed_json = json.loads(raw_body.decode("utf-8"))
        batch_req = IngestBatchRequest.model_validate(parsed_json)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AppError(
            status_code=400,
            code="E_MALFORMED_JSON",
            message="Malformed JSON payload in ingest batch.",
        ) from exc
    except ValidationError as exc:
        raise AppError(
            status_code=422,
            code="E_VALIDATION",
            message="Ingest batch validation failed.",
            details={"errors": exc.errors()},
        ) from exc

    with state.session_factory() as session:
        with session.begin():
            outcome = ingest_batch(session, req=batch_req, settings=state.settings)

    if outcome.has_heartbeat and _should_emit_heartbeat_sse(batch_req.endpoint_id):
        state.sse_hub.publish(
            "endpoint.heartbeat",
            {
                "endpoint_id": batch_req.endpoint_id,
                "seq": outcome.latest_hb_seq,
                "status": "online",
            },
        )

    if outcome.response.accepted > 0:
        state.sse_hub.publish(
            "telemetry.batch",
            {
                "endpoint_id": batch_req.endpoint_id,
                "count": outcome.response.accepted,
                "types": list(outcome.accepted_types),
            },
        )

    for det in outcome.detections:
        state.sse_hub.publish(
            "detection.created",
            {
                "detection_id": det.id,
                "rule_id": det.rule_id,
                "severity": det.severity,
                "incident_id": det.incident_id,
            },
        )
        for ev_type, ev_data in det.sse_events:
            state.sse_hub.publish(ev_type, ev_data)

    return outcome.response

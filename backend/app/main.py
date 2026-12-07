from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.agent.llm.circuit import LLMCircuitBreaker
from backend.app.agent.queue import recover_interrupted_jobs
from backend.app.agent.worker import InvestigationWorker
from backend.app.api.routers import (
    approvals,
    audit,
    awareness,
    backups,
    endpoints,
    health,
    incidents,
    overview_reports_lab,
    stream,
)
from backend.app.api.routers import (
    settings as settings_router,
)
from backend.app.backup.engine import LocalBackupEngine, recover_interrupted_backups
from backend.app.backup.scheduler import BackupScheduler
from backend.app.backup.store import BackupStore
from backend.app.core.errors import error_response, register_exception_handlers
from backend.app.core.ids import new_ulid
from backend.app.core.sse import SSEHub
from backend.app.db.migrate import initialize_database
from backend.app.db.session import create_db_engine, create_session_factory
from backend.app.deps import AppState, load_or_create_api_token
from backend.app.detect.engine import check_all_heartbeat_gaps
from backend.app.ingest.router import router as ingest_router
from backend.app.settings import Settings, get_settings

ALLOWED_HOST_PREFIXES = ("127.0.0.1", "localhost", "[::1]", "testserver")


def _build_app_state(cfg: Settings, *, api_token_override: str | None = None) -> AppState:
    """Initialize SQLite schema/seeds, connection pool, backup engine, SSE hub, and API token."""
    initialize_database(cfg)
    engine = create_db_engine(cfg.db_path)
    session_factory = create_session_factory(engine)
    api_token = (
        api_token_override
        or (cfg.cs_api_token.get_secret_value().strip() if cfg.cs_api_token else "")
        or load_or_create_api_token(cfg.api_token_path)
    )
    sse_hub = SSEHub(replay_size=500, keepalive_s=15.0)
    backup_store = BackupStore(cfg.resolved_data_dir / "backup_repo")
    recover_interrupted_backups(session_factory, backup_store, sse_hub=sse_hub)
    recover_interrupted_jobs(session_factory, sse_hub=sse_hub)
    backup_engine = LocalBackupEngine(session_factory, backup_store, sse_hub=sse_hub)
    backup_scheduler = BackupScheduler(
        session_factory=session_factory,
        engine=backup_engine,
        store=backup_store,
        sse_hub=sse_hub,
        interval_s=cfg.backup_interval_s,
        verify_interval_s=cfg.verify_interval_s,
        enabled=True,
    )
    llm_circuit_breaker = LLMCircuitBreaker(
        failure_threshold=cfg.circuit_failure_threshold,
        open_seconds=cfg.circuit_open_seconds,
    )
    investigation_worker = InvestigationWorker(
        session_factory=session_factory,
        backup_store=backup_store,
        settings=cfg,
        sse_hub=sse_hub,
        circuit_breaker=llm_circuit_breaker,
    )
    return AppState(
        settings=cfg,
        engine=engine,
        session_factory=session_factory,
        sse_hub=sse_hub,
        api_token=api_token,
        backup_store=backup_store,
        backup_engine=backup_engine,
        backup_scheduler=backup_scheduler,
        investigation_worker=investigation_worker,
        llm_circuit_breaker=llm_circuit_breaker,
    )


async def _heartbeat_watchdog_loop(state: AppState, stop_event: asyncio.Event) -> None:
    """Poll every 1 s for stale endpoint heartbeats and emit R7 detections."""
    while not stop_event.is_set():
        try:
            with state.session_factory() as session:
                with session.begin():
                    detections = check_all_heartbeat_gaps(session)
            for det in detections:
                state.sse_hub.publish(
                    "endpoint.heartbeat",
                    {"endpoint_id": det.endpoint_id, "seq": None, "status": "offline"},
                )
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
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=1.0)
        except TimeoutError:
            continue


def create_app(
    settings: Settings | None = None,
    *,
    api_token_override: str | None = None,
    enable_watchdog: bool = True,
) -> FastAPI:
    """Construct the FastAPI application with database, security middleware, and routers."""
    cfg = settings or get_settings()
    openapi_url = "/api/v1/openapi.json" if cfg.cs_env == "dev" else None

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
        state = _build_app_state(cfg, api_token_override=api_token_override)
        application.state.cs = state
        stop_event = asyncio.Event()
        watchdog_task: asyncio.Task[None] | None = None
        if enable_watchdog:
            watchdog_task = asyncio.create_task(_heartbeat_watchdog_loop(state, stop_event))
            state.backup_scheduler.start()
            state.investigation_worker.start()
        try:
            yield
        finally:
            stop_event.set()
            await state.investigation_worker.stop()
            state.backup_scheduler.shutdown()
            if watchdog_task is not None:
                watchdog_task.cancel()
                try:
                    await watchdog_task
                except asyncio.CancelledError:
                    pass
            state.engine.dispose()

    app = FastAPI(
        title="CyberSentinel API",
        version=cfg.app_version,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    register_exception_handlers(app)

    allowed_hosts = set(ALLOWED_HOST_PREFIXES)
    if cfg.cs_public_origin:
        pub_host = urlsplit(cfg.cs_public_origin.strip()).hostname
        if pub_host:
            allowed_hosts.add(pub_host.lower())
    if cfg.cs_cloud_mode:
        allowed_hosts.add("healthcheck.railway.app")

    @app.middleware("http")
    async def request_context_and_host_guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        req_id = new_ulid()
        request.state.request_id = req_id

        host_header = (request.headers.get("host") or "").split(":")[0].strip().lower()
        if host_header and host_header not in allowed_hosts:
            resp = error_response(
                status_code=403,
                code="E_FORBIDDEN_HOST",
                message="Only permitted Host headers are allowed.",
                details=None,
                request_id=req_id,
            )
            resp.headers["X-Request-ID"] = req_id
            return resp

        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        return response

    app.include_router(health.router)
    app.include_router(settings_router.router)
    app.include_router(audit.router)
    app.include_router(stream.router)
    app.include_router(ingest_router)
    app.include_router(endpoints.router)
    app.include_router(backups.router)
    app.include_router(incidents.router)
    app.include_router(approvals.router)
    app.include_router(awareness.router)
    app.include_router(overview_reports_lab.router)

    dist_dir = cfg.frontend_dist_dir
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    index_file = dist_dir / "index.html"
    if index_file.is_file():

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and candidate.is_relative_to(dist_dir.resolve()):
                return FileResponse(candidate)
            return FileResponse(index_file)

    return app


app = create_app()

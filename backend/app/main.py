from __future__ import annotations

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

from backend.app.settings import Settings, get_settings

ALLOWED_HOST_PREFIXES = ("127.0.0.1", "localhost", "[::1]", "testserver")


class HealthResponse(BaseModel):
    """Health check response schema."""

    model_config = ConfigDict(extra="forbid")

    status: str
    version: str
    db_ok: bool
    collector_status: str
    llm_status: str


def _build_health_payload(settings: Settings) -> HealthResponse:
    """Compute honest runtime health status without hard-coded fake states."""
    llm_state = "configured" if settings.gemini_configured else "unconfigured"
    if settings.llm_provider == "none" or settings.analysis_mode == "baseline":
        llm_state = "disabled"
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        db_ok=settings.db_path.exists(),
        collector_status="inactive",
        llm_status=llm_state,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct the FastAPI application with loopback guards and static UI serving."""
    cfg = settings or get_settings()
    openapi_url = "/api/v1/openapi.json" if cfg.cs_env == "dev" else None

    app = FastAPI(
        title="CyberSentinel API",
        version=cfg.app_version,
        openapi_url=openapi_url,
    )

    @app.middleware("http")
    async def verify_loopback_host_header(request: Request, call_next):  # type: ignore[no-untyped-def]
        host_header = (request.headers.get("host") or "").split(":")[0].strip().lower()
        if host_header and host_header not in ALLOWED_HOST_PREFIXES:
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "code": "E_FORBIDDEN_HOST",
                        "message": "Only localhost / 127.0.0.1 Host headers are permitted.",
                        "details": None,
                        "request_id": None,
                    }
                },
            )
        return await call_next(request)

    api_router = APIRouter(prefix="/api/v1")

    @api_router.get("/health", response_model=HealthResponse)
    def api_health() -> HealthResponse:
        return _build_health_payload(cfg)

    app.include_router(api_router)

    @app.get("/health", response_model=HealthResponse)
    def root_health() -> HealthResponse:
        return _build_health_payload(cfg)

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

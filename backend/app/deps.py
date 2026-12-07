from __future__ import annotations

import hmac
import secrets
import time
from collections import deque
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.agent.llm.circuit import LLMCircuitBreaker
from backend.app.agent.worker import InvestigationWorker
from backend.app.backup.engine import LocalBackupEngine
from backend.app.backup.scheduler import BackupScheduler
from backend.app.backup.store import BackupStore
from backend.app.core.errors import AppError
from backend.app.core.sse import SSEHub
from backend.app.settings import Settings


class MutatingRateLimiter:
    """In-memory sliding-window rate limiter for mutating API routes."""

    def __init__(self, *, max_requests: int = 30, window_seconds: float = 60.0) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = Lock()

    def check_and_record(self) -> bool:
        """Return True if under rate limit and record the request timestamp."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            while self._timestamps and self._timestamps[0] < cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= self._max_requests:
                return False
            self._timestamps.append(now)
            return True


@dataclass
class AppState:
    """Runtime container attached to app.state.cs."""

    settings: Settings
    engine: Engine
    session_factory: sessionmaker[Session]
    sse_hub: SSEHub
    api_token: str
    backup_store: BackupStore
    backup_engine: LocalBackupEngine
    backup_scheduler: BackupScheduler
    investigation_worker: InvestigationWorker
    llm_circuit_breaker: LLMCircuitBreaker
    rate_limiter: MutatingRateLimiter = field(default_factory=MutatingRateLimiter)


def load_or_create_api_token(token_path: Path) -> str:
    """Load existing local API token or generate a new 32-byte URL-safe token."""
    token_path.parent.mkdir(parents=True, exist_ok=True)
    if token_path.is_file():
        existing = token_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    token = secrets.token_urlsafe(32)
    token_path.write_text(token, encoding="utf-8")
    return token


def allowed_origins(settings: Settings) -> frozenset[str]:
    """Compute permitted Origin header values for mutating browser requests."""
    port = settings.cs_port
    origins = {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
    }
    if settings.cs_env == "dev":
        origins.update({"http://127.0.0.1:5173", "http://localhost:5173"})
    if settings.cs_public_origin:
        origins.add(settings.cs_public_origin.strip().rstrip("/").lower())
    return frozenset(origins)


def get_app_state(request: Request) -> AppState:
    """Retrieve initialized AppState from FastAPI application state."""
    return request.app.state.cs  # type: ignore[no-any-return]


AppStateDep = Annotated[AppState, Depends(get_app_state)]


def get_db_session(state: AppStateDep) -> Generator[Session, None, None]:
    """Provide a request-scoped SQLAlchemy session."""
    with state.session_factory() as session:
        yield session


DbSessionDep = Annotated[Session, Depends(get_db_session)]


def require_scope(scope: str) -> Callable[..., str]:
    """Dependency enforcing X-CS-Token auth, Origin checks on mutations, and rate limits."""

    def _checker(
        request: Request,
        state: AppStateDep,
    ) -> str:
        provided_token = request.headers.get("x-cs-token")
        if not provided_token or not hmac.compare_digest(provided_token, state.api_token):
            raise AppError(
                status_code=401,
                code="E_UNAUTHORIZED",
                message="Missing or invalid X-CS-Token.",
            )

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            if not origin or origin.strip().lower() not in allowed_origins(state.settings):
                raise AppError(
                    status_code=403,
                    code="E_FORBIDDEN_ORIGIN",
                    message="Mutating request requires a matching local Origin header.",
                )
            if not state.rate_limiter.check_and_record():
                raise AppError(
                    status_code=429,
                    code="E_RATE_LIMITED",
                    message="Rate limit exceeded for mutating requests (30 per minute).",
                )

        return f"local_operator:{scope}"

    return _checker

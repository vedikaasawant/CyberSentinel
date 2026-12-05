from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock

from sqlalchemy.orm import sessionmaker

from backend.app.core.audit import append_audit_entry
from backend.app.core.sse import SSEHub
from backend.app.core.time import format_utc_iso


@dataclass(frozen=True, slots=True)
class CircuitSnapshot:
    """Observable circuit breaker state for API/UI status reporting."""

    state: str  # "closed" | "open" | "half_open"
    consecutive_failures: int
    opens_at: str | None
    last_error_class: str | None


class LLMCircuitBreaker:
    """Consecutive-failure circuit breaker (Blueprint Section 8.11)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        open_seconds: int = 300,
    ) -> None:
        self._failure_threshold = max(1, failure_threshold)
        self._open_seconds = max(1, open_seconds)
        self._lock = Lock()
        self._failures = 0
        self._open_until: datetime | None = None
        self._last_error_class: str | None = None

    def snapshot(self, *, now: datetime | None = None) -> CircuitSnapshot:
        """Return current circuit state cleanly without side effects."""
        now_dt = now or datetime.now(UTC)
        with self._lock:
            if self._open_until is None:
                state = "closed"
                opens_at = None
            elif now_dt < self._open_until:
                state = "open"
                opens_at = format_utc_iso(self._open_until)
            else:
                state = "half_open"
                opens_at = None
            return CircuitSnapshot(
                state=state,
                consecutive_failures=self._failures,
                opens_at=opens_at,
                last_error_class=self._last_error_class,
            )

    def is_open(self, *, now: datetime | None = None) -> bool:
        """Return True when circuit is open and requests must degrade to baseline."""
        return self.snapshot(now=now).state == "open"

    def record_success(
        self,
        *,
        provider: str,
        session_factory: sessionmaker | None = None,  # type: ignore[type-arg]
        sse_hub: SSEHub | None = None,
    ) -> None:
        """Reset failure counters and close circuit if recovering from half_open."""
        transitioned = False
        with self._lock:
            if self._failures > 0 or self._open_until is not None:
                transitioned = self._open_until is not None
            self._failures = 0
            self._open_until = None
            self._last_error_class = None

        if transitioned:
            if session_factory is not None:
                with session_factory() as s:
                    with s.begin():
                        append_audit_entry(
                            s,
                            actor="llm_circuit",
                            actor_type="system",
                            action="llm.circuit_closed",
                            target_type="llm_provider",
                            target_id=provider,
                            details={"state": "closed"},
                        )
            if sse_hub is not None:
                sse_hub.publish("llm.status", {"circuit": "closed", "provider": provider})

    def record_failure(
        self,
        error_class: str,
        *,
        provider: str,
        immediate_open: bool = False,
        session_factory: sessionmaker | None = None,  # type: ignore[type-arg]
        sse_hub: SSEHub | None = None,
        now: datetime | None = None,
    ) -> CircuitSnapshot:
        """Increment failure counter and open circuit on auth error or threshold."""
        now_dt = now or datetime.now(UTC)
        opened_now = False
        with self._lock:
            self._failures += 1
            self._last_error_class = error_class
            if immediate_open or self._failures >= self._failure_threshold:
                if self._open_until is None or now_dt >= self._open_until:
                    opened_now = True
                self._open_until = now_dt + timedelta(seconds=self._open_seconds)

        snap = self.snapshot(now=now_dt)
        if opened_now:
            if session_factory is not None:
                with session_factory() as s:
                    with s.begin():
                        append_audit_entry(
                            s,
                            actor="llm_circuit",
                            actor_type="system",
                            action="llm.circuit_opened",
                            target_type="llm_provider",
                            target_id=provider,
                            details={
                                "error_class": error_class,
                                "opens_until": snap.opens_at,
                                "failures": snap.consecutive_failures,
                            },
                        )
            if sse_hub is not None:
                sse_hub.publish("llm.status", {"circuit": "open", "provider": provider})
        return snap

    def reset(self) -> None:
        """Reset internal counters cleanly (used in deterministic tests)."""
        with self._lock:
            self._failures = 0
            self._open_until = None
            self._last_error_class = None

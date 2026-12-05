from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

LLMOutcome = Literal[
    "ok", "timeout", "rate_limited", "auth_error", "server_error", "invalid_output"
]


class LLMProviderConfigError(Exception):
    """Raised when an external LLM provider is unconfigured or lacks credentials."""


class LLMRetryableError(Exception):
    """Raised on transient timeout, 5xx, or 429 provider failures."""

    def __init__(self, message: str, *, outcome: LLMOutcome) -> None:
        super().__init__(message)
        self.outcome = outcome


class LLMAuthOrQuotaError(Exception):
    """Raised when authentication fails or daily/hard quota is exhausted."""

    def __init__(self, message: str, *, outcome: LLMOutcome = "auth_error") -> None:
        super().__init__(message)
        self.outcome = outcome


@dataclass(frozen=True, slots=True)
class ProviderCapabilityInfo:
    """Observed metadata for a configured LLM provider and selected model."""

    provider: str
    model: str
    configured: bool
    supports_function_calling: bool
    supports_structured_output: bool
    notes: str | None = None


def classify_provider_error(exc: Exception) -> LLMOutcome:
    """Classify a provider exception deterministically per Blueprint Section 8.11."""
    if isinstance(exc, (TimeoutError,)):
        return "timeout"

    msg = str(exc).lower()
    if any(k in msg for k in ("timed out", "timeout", "deadline exceeded", "readtimeout")):
        return "timeout"
    if any(
        k in msg
        for k in (
            "api key not valid",
            "api_key_invalid",
            "invalid api key",
            "unauthorized",
            "401",
            "permission_denied",
            "403",
        )
    ):
        return "auth_error"
    if any(k in msg for k in ("quota", "resource_exhausted", "429", "rate limit", "too many")):
        return "rate_limited"
    if any(k in msg for k in ("validation", "unexpectedmodelbehavior", "invalid_output", "schema")):
        return "invalid_output"
    return "server_error"

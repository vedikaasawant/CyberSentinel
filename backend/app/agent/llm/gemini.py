from __future__ import annotations

import time
from typing import Any

from google import genai
from pydantic import BaseModel
from pydantic_ai.models.google import GoogleModel
from pydantic_ai.providers.google import GoogleProvider
from pydantic_ai.settings import ModelSettings

from backend.app.agent.llm.base import LLMProviderConfigError, ProviderCapabilityInfo
from backend.app.settings import Settings


class GeminiSmokeEcho(BaseModel):
    """Minimal structured output schema used only for authenticated connectivity check."""

    status: str
    model_ready: bool


def resolve_gemini_model_name(settings: Settings) -> str:
    """Resolve configured Gemini model name without hardcoding an unverified fallback."""
    model_name = settings.llm_model.strip()
    if not model_name:
        raise LLMProviderConfigError(
            "LLM_MODEL is not configured; set a verified model in config/default.toml or .env."
        )
    return model_name


def build_gemini_model(settings: Settings) -> GoogleModel:
    """Build a Pydantic AI GoogleModel backed by the local GEMINI_API_KEY SecretStr."""
    if not settings.gemini_configured or settings.gemini_api_key is None:
        raise LLMProviderConfigError(
            "GEMINI_API_KEY is missing or unset; set it in local .env before live agent calls."
        )
    api_key = settings.gemini_api_key.get_secret_value().strip()
    model_name = resolve_gemini_model_name(settings)
    provider = GoogleProvider(api_key=api_key)
    return GoogleModel(
        model_name,
        provider=provider,
        settings=ModelSettings(
            temperature=0.0,
            timeout=float(settings.llm_timeout_s),
        ),
    )


def list_available_gemini_models(settings: Settings) -> list[str]:
    """Query the Gemini API for currently available models using the local API key."""
    if not settings.gemini_configured or settings.gemini_api_key is None:
        raise LLMProviderConfigError("GEMINI_API_KEY is missing or unset.")
    api_key = settings.gemini_api_key.get_secret_value().strip()
    client = genai.Client(api_key=api_key)
    names: list[str] = []
    for model in client.models.list():
        name = getattr(model, "name", None)
        if name:
            names.append(str(name).removeprefix("models/"))
    return sorted(names)


def get_gemini_capabilities(settings: Settings) -> ProviderCapabilityInfo:
    """Return configured capability profile without making network calls or leaking keys."""
    model_name = settings.llm_model.strip() or "(unconfigured)"
    return ProviderCapabilityInfo(
        provider="gemini",
        model=model_name,
        configured=settings.gemini_configured,
        supports_function_calling=True,
        supports_structured_output=True,
        notes="Outbound synthetic sanitized evidence only; SecretStr never logged or returned.",
    )


def probe_gemini_smoke(settings: Settings) -> dict[str, Any]:
    """Perform a minimal authenticated Gemini structured-output + tool-ready smoke check."""
    if not settings.gemini_configured or settings.gemini_api_key is None:
        raise LLMProviderConfigError("GEMINI_API_KEY is missing or unset.")
    model_name = resolve_gemini_model_name(settings)
    api_key = settings.gemini_api_key.get_secret_value().strip()
    client = genai.Client(api_key=api_key)
    t0 = time.perf_counter()
    resp = client.models.generate_content(
        model=model_name,
        contents="Respond with JSON status='ok' and model_ready=true.",
        config={
            "response_mime_type": "application/json",
            "response_schema": GeminiSmokeEcho,
            "temperature": 0.0,
        },
    )
    latency_ms = int((time.perf_counter() - t0) * 1000)
    parsed = GeminiSmokeEcho.model_validate_json(resp.text or "{}")
    usage = getattr(resp, "usage_metadata", None)
    return {
        "ok": parsed.model_ready,
        "provider": "gemini",
        "model": model_name,
        "latency_ms": latency_ms,
        "input_tokens": getattr(usage, "prompt_token_count", None),
        "output_tokens": getattr(usage, "candidates_token_count", None),
    }

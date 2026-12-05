from __future__ import annotations

import httpx

from backend.app.agent.llm.base import LLMProviderConfigError, ProviderCapabilityInfo
from backend.app.settings import Settings


def get_ollama_capabilities(settings: Settings) -> ProviderCapabilityInfo:
    """Return optional local Ollama adapter profile (never mandatory)."""
    return ProviderCapabilityInfo(
        provider="ollama",
        model=settings.llm_model.strip() or "qwen2.5:7b",
        configured=bool(settings.ollama_base_url),
        supports_function_calling=True,
        supports_structured_output=True,
        notes="Optional local loopback provider (http://127.0.0.1:11434); not mandatory for MVP.",
    )


def probe_ollama_available(settings: Settings) -> bool:
    """Check whether a local Ollama daemon responds on configured loopback URL."""
    base = settings.ollama_base_url.rstrip("/")
    if not (base.startswith("http://127.0.0.1") or base.startswith("http://localhost")):
        raise LLMProviderConfigError("Ollama base URL must bind to localhost/127.0.0.1 only.")
    try:
        resp = httpx.get(f"{base}/api/tags", timeout=1.5)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False

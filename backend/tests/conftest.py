from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.settings import Settings

TEST_API_TOKEN = "test-operator-token-abcd1234"  # pragma: allowlist secret
TEST_GEMINI_KEY = "AIzaTestSyntheticKey9999"  # pragma: allowlist secret
TEST_COLLECTOR_SECRET = "collector-hmac-secret-5678"  # pragma: allowlist secret


@pytest.fixture()
def test_settings(tmp_path) -> Settings:  # type: ignore[no-untyped-def]
    """Create isolated application settings backed by a temporary data directory."""
    return Settings(
        cs_env="dev",
        cs_data_dir=tmp_path / "data",
        cs_sandbox_root=tmp_path / "sandbox",
        cs_bind_host="127.0.0.1",
        cs_port=8787,
        gemini_api_key=TEST_GEMINI_KEY,  # type: ignore[arg-type]
        cs_collector_secret=TEST_COLLECTOR_SECRET,  # type: ignore[arg-type]
    )


@pytest.fixture()
def client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient with initialized SQLite DB and test token."""
    app = create_app(test_settings, api_token_override=TEST_API_TOKEN)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    """Headers for authenticated read requests."""
    return {"X-CS-Token": TEST_API_TOKEN}


@pytest.fixture()
def mutating_headers() -> dict[str, str]:
    """Headers for authenticated mutating requests with valid loopback Origin."""
    return {
        "X-CS-Token": TEST_API_TOKEN,
        "Origin": "http://127.0.0.1:8787",
    }

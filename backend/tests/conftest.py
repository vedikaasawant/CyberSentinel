from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from backend.app.main import create_app
from backend.app.settings import Settings


@pytest.fixture()
def test_settings(tmp_path) -> Settings:  # type: ignore[no-untyped-def]
    """Create isolated application settings backed by a temporary data directory."""
    return Settings(
        cs_env="dev",
        cs_data_dir=tmp_path / "data",
        cs_sandbox_root=tmp_path / "sandbox",
        cs_bind_host="127.0.0.1",
        cs_port=8787,
    )


@pytest.fixture()
def client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient using isolated settings."""
    app = create_app(test_settings)
    with TestClient(app) as test_client:
        yield test_client

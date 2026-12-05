from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_endpoints_return_ok(client: TestClient) -> None:
    """Verify /health and /api/v1/health report live DB readiness after startup."""
    for path in ("/health", "/api/v1/health"):
        response = client.get(path)
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "ok"
        assert payload["version"] == "0.1.0"
        assert payload["db_ok"] is True
        assert payload["collector_status"] == "inactive"
        assert payload["llm_status"] == "configured"


def test_non_loopback_host_header_rejected(client: TestClient) -> None:
    """Verify non-loopback Host headers are rejected with 403."""
    response = client.get("/api/v1/health", headers={"Host": "evil.example.com"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "E_FORBIDDEN_HOST"
    assert response.json()["error"]["request_id"]

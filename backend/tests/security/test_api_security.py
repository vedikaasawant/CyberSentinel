from __future__ import annotations

import json

from fastapi.testclient import TestClient

from backend.tests.conftest import TEST_API_TOKEN, TEST_COLLECTOR_SECRET, TEST_GEMINI_KEY


def test_auth_matrix_requires_valid_token_and_origin(
    client: TestClient,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Verify missing/invalid tokens return 401 and bad/missing Origin returns 403."""
    protected_gets = [
        "/api/v1/settings",
        "/api/v1/rules",
        "/api/v1/audit",
        "/api/v1/audit/verify",
    ]
    for route in protected_gets:
        r_missing = client.get(route)
        assert r_missing.status_code == 401
        assert r_missing.json()["error"]["code"] == "E_UNAUTHORIZED"

        r_bad = client.get(route, headers={"X-CS-Token": "wrong-token"})
        assert r_bad.status_code == 401
        assert r_bad.json()["error"]["code"] == "E_UNAUTHORIZED"

    # Mutating route without Origin or with evil Origin -> 403
    r_no_origin = client.put(
        "/api/v1/settings/analysis_mode",
        headers=auth_headers,
        json={"value": "baseline"},
    )
    assert r_no_origin.status_code == 403
    assert r_no_origin.json()["error"]["code"] == "E_FORBIDDEN_ORIGIN"

    r_bad_origin = client.put(
        "/api/v1/settings/analysis_mode",
        headers={**auth_headers, "Origin": "https://attacker.example"},
        json={"value": "baseline"},
    )
    assert r_bad_origin.status_code == 403
    assert r_bad_origin.json()["error"]["code"] == "E_FORBIDDEN_ORIGIN"

    # Valid token + valid Origin succeeds and rejects unknown extra body fields
    r_ok = client.put(
        "/api/v1/settings/analysis_mode",
        headers=mutating_headers,
        json={"value": "baseline"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["value"] == "baseline"

    r_extra = client.put(
        "/api/v1/settings/analysis_mode",
        headers=mutating_headers,
        json={"value": "auto", "unexpected": True},
    )
    assert r_extra.status_code == 422
    assert r_extra.json()["error"]["code"] == "E_VALIDATION"


def test_secret_masking_and_readonly_secret_protection(
    client: TestClient,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Secrets must be masked to configured/last4 and never exposed or mutable via API."""
    resp = client.get("/api/v1/settings", headers=auth_headers)
    assert resp.status_code == 200
    body_text = json.dumps(resp.json())

    for secret_val in (TEST_GEMINI_KEY, TEST_COLLECTOR_SECRET, TEST_API_TOKEN):
        assert secret_val not in body_text

    secrets_obj = resp.json()["secrets"]
    assert secrets_obj["gemini_api_key"] == {"configured": True, "last4": "9999"}
    assert secrets_obj["cs_collector_secret"] == {"configured": True, "last4": "5678"}
    assert secrets_obj["api_token"] == {"configured": True, "last4": "1234"}

    r_put_secret = client.put(
        "/api/v1/settings/gemini_api_key",
        headers=mutating_headers,
        json={"value": "new-secret"},
    )
    assert r_put_secret.status_code == 403
    assert r_put_secret.json()["error"]["code"] == "E_SECRET_READONLY"


def test_mutating_rate_limit_enforced(
    client: TestClient,
    mutating_headers: dict[str, str],
) -> None:
    """More than 30 mutating requests within 60s must return 429 E_RATE_LIMITED."""
    for _ in range(30):
        ok = client.put(
            "/api/v1/settings/heartbeat_interval_s",
            headers=mutating_headers,
            json={"value": 5},
        )
        assert ok.status_code == 200

    limited = client.put(
        "/api/v1/settings/heartbeat_interval_s",
        headers=mutating_headers,
        json={"value": 5},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "E_RATE_LIMITED"

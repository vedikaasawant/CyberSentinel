from __future__ import annotations

import asyncio

from fastapi.testclient import TestClient

from backend.app.core.sse import SSEHub
from backend.app.main import create_app
from backend.app.settings import Settings
from backend.tests.conftest import TEST_API_TOKEN


async def test_sse_hub_delivery_topic_filter_and_replay() -> None:
    """SSEHub must assign monotonic IDs, filter by topic, and replay via Last-Event-ID."""
    hub = SSEHub(replay_size=500, keepalive_s=0.05)
    ev1 = hub.publish("audit.appended", {"audit_id": 1})
    ev2 = hub.publish("incident.created", {"incident_id": "01JTEST0000000000000000001"})
    ev3 = hub.publish("audit.appended", {"audit_id": 2})

    assert (ev1.id, ev2.id, ev3.id) == (1, 2, 3)

    replayed = hub.replay_since(1, topics=frozenset({"audit"}))
    assert [ev.id for ev in replayed] == [3]

    frames: list[str] = []
    sub = hub.subscribe(topics=frozenset({"audit"}), last_event_id=1)
    first_frame = await anext(sub)
    frames.append(first_frame)

    hub.publish("incident.updated", {"incident_id": "ignored"})
    hub.publish("audit.appended", {"audit_id": 3})
    second_frame = await asyncio.wait_for(anext(sub), timeout=1.0)
    frames.append(second_frame)
    await sub.aclose()

    assert "id: 3\nevent: audit.appended" in frames[0]
    assert "id: 5\nevent: audit.appended" in frames[1]


def test_settings_audit_rules_and_verify_integration(
    client: TestClient,
    auth_headers: dict[str, str],
    mutating_headers: dict[str, str],
) -> None:
    """Settings updates must create verifiable audit rows and rules endpoint returns R1-R8."""
    rules_resp = client.get("/api/v1/rules", headers=auth_headers)
    assert rules_resp.status_code == 200
    assert [r["id"] for r in rules_resp.json()] == ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"]

    upd = client.put(
        "/api/v1/settings/backup_interval_s",
        headers=mutating_headers,
        json={"value": 120},
    )
    assert upd.status_code == 200

    audit_resp = client.get("/api/v1/audit?action=settings.updated", headers=auth_headers)
    assert audit_resp.status_code == 200
    items = audit_resp.json()["items"]
    assert len(items) == 1
    assert items[0]["target_id"] == "backup_interval_s"

    verify_resp = client.get("/api/v1/audit/verify", headers=auth_headers)
    assert verify_resp.status_code == 200
    vdata = verify_resp.json()
    assert vdata["ok"] is True
    assert vdata["checked"] == 1
    assert "tamper-evident" in vdata["tamper_model"]

    replayed = client.app.state.cs.sse_hub.replay_since(0)  # type: ignore[attr-defined]
    assert [ev.event for ev in replayed] == ["audit.appended", "audit.appended"]


async def test_http_stream_endpoint_replays_events(test_settings: Settings) -> None:
    """GET /api/v1/stream must enforce auth and stream replayed frames via Last-Event-ID."""
    app = create_app(test_settings, api_token_override=TEST_API_TOKEN)
    with TestClient(app) as sync_client:
        assert sync_client.get("/api/v1/stream").status_code == 401
        bad = sync_client.get(
            "/api/v1/stream",
            headers={"X-CS-Token": TEST_API_TOKEN, "Last-Event-ID": "abc"},
        )
        assert bad.status_code == 422

    async with app.router.lifespan_context(app):
        hub: SSEHub = app.state.cs.sse_hub
        hub.publish("audit.appended", {"audit_id": 10, "action": "first"})
        hub.publish("audit.appended", {"audit_id": 11, "action": "second"})

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/v1/stream",
            "raw_path": b"/api/v1/stream",
            "query_string": b"topics=audit",
            "headers": [
                (b"host", b"127.0.0.1:8787"),
                (b"x-cs-token", TEST_API_TOKEN.encode("ascii")),
                (b"last-event-id", b"1"),
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8787),
        }

        status_code = 0
        resp_headers: dict[bytes, bytes] = {}
        chunks: list[bytes] = []
        disconnected = asyncio.Event()

        async def receive() -> dict[str, str]:
            await disconnected.wait()
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])  # type: ignore[arg-type]
                resp_headers.update(dict(message["headers"]))  # type: ignore[arg-type]
            elif message["type"] == "http.response.body":
                body = bytes(message.get("body", b""))  # type: ignore[arg-type]
                if body:
                    chunks.append(body)
                    disconnected.set()

        task = asyncio.create_task(app(scope, receive, send))
        await asyncio.wait_for(disconnected.wait(), timeout=2.0)
        await asyncio.sleep(0.05)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

        assert status_code == 200
        assert resp_headers[b"content-type"].startswith(b"text/event-stream")
        decoded = b"".join(chunks).decode("utf-8")
        assert "id: 2" in decoded
        assert "event: audit.appended" in decoded
        assert '"audit_id":11' in decoded

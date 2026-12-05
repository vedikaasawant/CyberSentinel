from __future__ import annotations

import asyncio
import json
from collections import deque
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from typing import Any

from backend.app.core.time import utc_now_iso


@dataclass(frozen=True, slots=True)
class SSEEvent:
    """Immutable SSE event frame stored in the replay ring."""

    id: int
    event: str
    data: dict[str, Any]

    def encode(self) -> str:
        """Serialize into standard text/event-stream frame format."""
        payload = json.dumps(self.data, separators=(",", ":"), ensure_ascii=False)
        return f"id: {self.id}\nevent: {self.event}\ndata: {payload}\n\n"


class SSEHub:
    """In-memory Server-Sent Events broadcaster with monotonic IDs and bounded replay ring."""

    def __init__(self, *, replay_size: int = 500, keepalive_s: float = 15.0) -> None:
        self._next_id = 1
        self._ring: deque[SSEEvent] = deque(maxlen=replay_size)
        self._subscribers: set[tuple[asyncio.Queue[SSEEvent], frozenset[str] | None]] = set()
        self._keepalive_s = keepalive_s

    def publish(self, event_type: str, data: dict[str, Any] | None = None) -> SSEEvent:
        """Publish an event to the replay ring and all matching active subscribers."""
        body = dict(data or {})
        body.setdefault("ts", utc_now_iso())
        event = SSEEvent(id=self._next_id, event=event_type, data=body)
        self._next_id += 1
        self._ring.append(event)

        for queue, topics in list(self._subscribers):
            if self._matches_topics(event.event, topics):
                try:
                    queue.put_nowait(event)
                except asyncio.QueueFull:
                    # Drop oldest buffered frame for slow client rather than blocking publishers
                    try:
                        queue.get_nowait()
                        queue.put_nowait(event)
                    except asyncio.QueueEmpty:
                        pass
        return event

    def replay_since(
        self,
        last_event_id: int | None,
        topics: frozenset[str] | None = None,
    ) -> list[SSEEvent]:
        """Return buffered events strictly newer than last_event_id matching topics."""
        if last_event_id is None:
            return []
        return [
            ev
            for ev in self._ring
            if ev.id > last_event_id and self._matches_topics(ev.event, topics)
        ]

    async def subscribe(
        self,
        *,
        topics: frozenset[str] | None = None,
        last_event_id: int | None = None,
    ) -> AsyncGenerator[str, None]:
        """Yield SSE frames starting with replay buffer then live events and keepalives."""
        queue: asyncio.Queue[SSEEvent] = asyncio.Queue(maxsize=256)
        entry = (queue, topics)
        self._subscribers.add(entry)
        try:
            for ev in self.replay_since(last_event_id, topics):
                yield ev.encode()
            while True:
                try:
                    ev = await asyncio.wait_for(queue.get(), timeout=self._keepalive_s)
                    yield ev.encode()
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            self._subscribers.discard(entry)

    @property
    def subscriber_count(self) -> int:
        """Return active SSE subscriber count."""
        return len(self._subscribers)

    @staticmethod
    def _matches_topics(event_type: str, topics: frozenset[str] | None) -> bool:
        if not topics:
            return True
        prefix = event_type.split(".", 1)[0]
        return event_type in topics or prefix in topics

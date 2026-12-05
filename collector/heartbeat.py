from __future__ import annotations

import time
from typing import Any


class HeartbeatEmitter:
    """Tracks collector uptime and builds periodic heartbeat payloads."""

    def __init__(self, *, collector_version: str = "0.1.0") -> None:
        self._started_monotonic = time.monotonic()
        self._version = collector_version

    def build_payload(self, *, spooled_count: int = 0) -> dict[str, Any]:
        """Build a compact heartbeat payload without sensitive host data."""
        return {
            "status": "ok",
            "collector_version": self._version,
            "uptime_s": round(time.monotonic() - self._started_monotonic, 2),
            "spooled_events": spooled_count,
        }

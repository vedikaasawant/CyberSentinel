from __future__ import annotations

import json
import os
import time
from collections import deque
from pathlib import Path
from threading import Lock
from typing import Any

import httpx
from backend.app.core.time import utc_now_iso
from backend.app.ingest.hmac_auth import compute_batch_signature

MAX_BATCH_SIZE = 500
MAX_SPOOL_SIZE = 2000


class BatchSender:
    """Queues, deduplicates, HMAC-signs, and reliably sends telemetry batches to the API."""

    def __init__(
        self,
        *,
        endpoint_id: str,
        api_url: str,
        collector_secret: str,
        hostname: str,
        sandbox_root: str,
        heartbeat_interval_s: int = 5,
        collector_version: str = "0.1.0",
        state_file: Path | None = None,
        spool_file: Path | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint_id = endpoint_id
        self.api_url = api_url.rstrip("/")
        self._secret = collector_secret
        self._hostname = hostname
        self._sandbox_root = sandbox_root
        self._heartbeat_interval_s = heartbeat_interval_s
        self._collector_version = collector_version
        self._state_file = state_file
        self._spool_file = spool_file
        self._transport = transport

        self._lock = Lock()
        self._queue: deque[dict[str, Any]] = deque(maxlen=MAX_SPOOL_SIZE)
        self._recent_dedupe: dict[tuple[str, str], float] = {}
        self._seq, self._batch_seq = self._load_counters()
        self._load_spool_file()

    def _load_counters(self) -> tuple[int, int]:
        if self._state_file and self._state_file.is_file():
            try:
                data = json.loads(self._state_file.read_text(encoding="utf-8"))
                return int(data.get("next_seq", 1)), int(data.get("next_batch_seq", 1))
            except Exception:
                pass
        return 1, 1

    def _save_counters(self) -> None:
        if not self._state_file:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        self._state_file.write_text(
            json.dumps({"next_seq": self._seq, "next_batch_seq": self._batch_seq}),
            encoding="utf-8",
        )

    def _load_spool_file(self) -> None:
        if not self._spool_file or not self._spool_file.is_file():
            return
        try:
            for line in self._spool_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._queue.append(json.loads(line))
            self._spool_file.unlink(missing_ok=True)
        except Exception:
            pass

    def persist_spool(self) -> None:
        """Persist any unsent buffered events to a bounded local spool file on shutdown."""
        if not self._spool_file:
            return
        with self._lock:
            if not self._queue:
                self._spool_file.unlink(missing_ok=True)
                return
            self._spool_file.parent.mkdir(parents=True, exist_ok=True)
            lines = [json.dumps(ev, separators=(",", ":")) for ev in self._queue]
            self._spool_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @property
    def queued_count(self) -> int:
        with self._lock:
            return len(self._queue)

    def enqueue(self, event_type: str, payload: dict[str, Any]) -> bool:
        """Assign monotonic sequence number and enqueue event, deduplicating rapid repeats."""
        now_m = time.monotonic()
        dedupe_target = str(
            payload.get("rel_path") or payload.get("new_rel_path") or payload.get("pid") or ""
        )
        with self._lock:
            if event_type in ("file_modify", "file_create") and dedupe_target:
                key = (event_type, dedupe_target)
                prev_t = self._recent_dedupe.get(key)
                if prev_t is not None and (now_m - prev_t) < 0.15:
                    return False
                self._recent_dedupe[key] = now_m
                if len(self._recent_dedupe) > 1000:
                    self._recent_dedupe = {
                        k: v for k, v in self._recent_dedupe.items() if (now_m - v) < 5.0
                    }

            ev = {
                "seq": self._seq,
                "ts": utc_now_iso(),
                "type": event_type,
                "payload": payload,
            }
            self._seq += 1
            self._queue.append(ev)
            self._save_counters()
            return True

    def flush(self, *, max_retries: int = 2) -> tuple[bool, int]:
        """Send up to MAX_BATCH_SIZE queued events; keep events spooled on transient failure."""
        with self._lock:
            if not self._queue:
                return True, 0
            batch_events = [
                self._queue.popleft() for _ in range(min(len(self._queue), MAX_BATCH_SIZE))
            ]
            batch_seq = self._batch_seq
            self._batch_seq += 1
            self._save_counters()

        body = {
            "endpoint_id": self.endpoint_id,
            "batch_seq": batch_seq,
            "hostname": self._hostname,
            "os": os.name,
            "collector_version": self._collector_version,
            "sandbox_root": self._sandbox_root,
            "heartbeat_interval_s": self._heartbeat_interval_s,
            "events": batch_events,
        }
        raw_bytes = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        signature = compute_batch_signature(self._secret, raw_bytes)
        headers = {
            "Content-Type": "application/json",
            "X-CS-Signature": signature,
        }

        delay = 0.25
        for attempt in range(max_retries + 1):
            try:
                with httpx.Client(timeout=5.0, transport=self._transport) as client:
                    resp = client.post(
                        f"{self.api_url}/api/v1/ingest/batch",
                        content=raw_bytes,
                        headers=headers,
                    )
                if resp.status_code == 200:
                    return True, len(batch_events)
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    # Non-retryable validation or auth rejection: do not infinite-loop
                    return False, 0
            except httpx.HTTPError:
                pass
            if attempt < max_retries:
                time.sleep(delay)
                delay = min(delay * 2, 2.0)

        # Restore unsent events to front of bounded queue for retry on next flush
        with self._lock:
            for ev in reversed(batch_events):
                if len(self._queue) < MAX_SPOOL_SIZE:
                    self._queue.appendleft(ev)
        return False, 0

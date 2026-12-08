from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import psutil
from backend.app.core.time import format_utc_iso


class ProcessPoller:
    """Polls user-mode processes at 1 s intervals and emits newly observed process starts."""

    def __init__(self, *, seed_existing: bool = True) -> None:
        self._seen: set[tuple[int, float]] = set()
        if seed_existing:
            for proc in psutil.process_iter(["pid", "create_time"]):
                try:
                    info = proc.info
                    self._seen.add((int(info["pid"]), float(info["create_time"])))
                except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError, TypeError):
                    continue

    def poll(self) -> list[dict[str, Any]]:
        """Return metadata for processes started since the previous poll."""
        events: list[dict[str, Any]] = []
        current_seen: set[tuple[int, float]] = set()
        for proc in psutil.process_iter(["pid", "create_time"]):
            try:
                info = proc.info
                pid = int(info["pid"])
                ctime = float(info["create_time"])
                key = (pid, ctime)
                current_seen.add(key)
                if key in self._seen:
                    continue
                # Query expensive PEB/cwd attributes only for newly spawned processes.
                detail = proc.as_dict(attrs=["ppid", "name", "cmdline", "cwd"], ad_value=None)
                ppid = int(detail.get("ppid") or 0)
                parent_name = ""
                if ppid > 0:
                    try:
                        parent_name = psutil.Process(ppid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        parent_name = ""
                cmdline_parts = detail.get("cmdline") or []
                cmdline = " ".join(str(p) for p in cmdline_parts)[:200]
                events.append(
                    {
                        "pid": pid,
                        "ppid": ppid,
                        "name": str(detail.get("name") or ""),
                        "cmdline": cmdline,
                        "cwd": str(detail.get("cwd") or ""),
                        "parent_name": parent_name,
                        "started_at": format_utc_iso(datetime.fromtimestamp(ctime, tz=UTC)),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError, TypeError):
                continue

        self._seen.update(current_seen)
        # Prune exited processes to keep memory bounded
        if len(self._seen) > 4096:
            self._seen = current_seen
        return events

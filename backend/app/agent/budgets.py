from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def query_daily_tokens_used(session: Session, *, now: datetime | None = None) -> int:
    """Return actual total tokens recorded across llm_calls since UTC midnight today."""
    now_dt = now or datetime.now(UTC)
    day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0).strftime(
        "%Y-%m-%dT%H:%M:%S.000Z"
    )
    total = session.execute(
        text(
            """
            SELECT COALESCE(SUM(COALESCE(tokens_in, 0) + COALESCE(tokens_out, 0)), 0)
            FROM llm_calls
            WHERE created_at >= :day_start
            """
        ),
        {"day_start": day_start},
    ).scalar()
    return int(total or 0)


@dataclass
class AgentBudgetTracker:
    """Enforces step, time, per-tool, invalid-retry, and token budgets (Section 8.10)."""

    max_steps: int = 14
    max_seconds: int = 120
    max_tokens_in: int = 60000
    max_tokens_out: int = 8000
    daily_token_budget: int = 300000
    same_tool_limit: int = 4
    verify_integrity_limit: int = 3
    max_invalid_retries: int = 3
    daily_tokens_baseline: int = 0

    started_monotonic: float = field(default_factory=time.monotonic)
    steps_used: int = 0
    total_steps_logged: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    invalid_retries: int = 0
    calls_per_tool: dict[str, int] = field(default_factory=dict)
    seen_call_hashes: set[tuple[str, str]] = field(default_factory=set)

    def elapsed_seconds(self) -> float:
        """Elapsed wall-clock seconds since investigation started."""
        return max(0.0, time.monotonic() - self.started_monotonic)

    def check_global_budget(self) -> str | None:
        """Return exceeded limit reason string if any global budget tripped, else None."""
        if self.steps_used >= self.max_steps:
            return f"Step budget exhausted ({self.steps_used}/{self.max_steps})."
        if self.elapsed_seconds() >= float(self.max_seconds):
            return (
                f"Wall-clock budget exhausted ({self.elapsed_seconds():.1f}s/{self.max_seconds}s)."
            )
        if self.tokens_in > self.max_tokens_in:
            return f"Input token budget exhausted ({self.tokens_in}/{self.max_tokens_in})."
        if self.tokens_out > self.max_tokens_out:
            return f"Output token budget exhausted ({self.tokens_out}/{self.max_tokens_out})."
        if (
            self.daily_tokens_baseline + self.tokens_in + self.tokens_out
        ) >= self.daily_token_budget:
            return f"Daily token budget exhausted ({self.daily_token_budget})."
        return None

    def check_tool_call(
        self, tool_name: str, args_sha256: str
    ) -> tuple[bool, str | None, str | None]:
        """Validate step/per-tool/duplicate call budgets before invoking a tool."""
        global_err = self.check_global_budget()
        if global_err is not None:
            return False, "E_BUDGET", global_err

        cap = (
            self.verify_integrity_limit
            if tool_name == "verify_backup_integrity"
            else self.same_tool_limit
        )
        count = self.calls_per_tool.get(tool_name, 0)
        if count >= cap:
            return False, "E_BUDGET", f"Tool '{tool_name}' call limit reached ({count}/{cap})."

        if (tool_name, args_sha256) in self.seen_call_hashes:
            return (
                False,
                "E_PRECONDITION",
                f"Identical args already used for '{tool_name}'; gather new evidence or conclude.",
            )
        return True, None, None

    def reset_for_retry(self) -> None:
        """Reset per-run step/call counters when restarting agent.run cleanly after retry."""
        self.steps_used = 0
        self.invalid_retries = 0
        self.calls_per_tool.clear()
        self.seen_call_hashes.clear()

    def record_tool_call(
        self, tool_name: str, args_sha256: str, *, deduplicate: bool = True
    ) -> int:
        """Record an executed tool step and return monotonic 1-based persisted step number."""
        self.steps_used += 1
        self.total_steps_logged += 1
        self.calls_per_tool[tool_name] = self.calls_per_tool.get(tool_name, 0) + 1
        if deduplicate:
            self.seen_call_hashes.add((tool_name, args_sha256))
        return self.total_steps_logged

    def record_invalid_arg(self) -> tuple[bool, int]:
        """Increment invalid-argument counter and return (budget_exhausted, remaining)."""
        self.invalid_retries += 1
        exhausted = self.invalid_retries > self.max_invalid_retries
        return exhausted, max(0, self.max_invalid_retries - self.invalid_retries)

    def add_usage(self, tokens_in: int | None, tokens_out: int | None) -> None:
        """Accumulate observed provider token usage without fabricating missing numbers."""
        if tokens_in is not None and tokens_in >= 0:
            self.tokens_in += int(tokens_in)
        if tokens_out is not None and tokens_out >= 0:
            self.tokens_out += int(tokens_out)

    def remaining_snapshot(self) -> dict[str, Any]:
        """Return remaining budget counters exposed to T01 and investigation detail API."""
        return {
            "steps_used": self.steps_used,
            "steps_left": max(0, self.max_steps - self.steps_used),
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "tokens_left": max(0, self.max_tokens_in - self.tokens_in),
            "seconds_left": max(0, int(round(self.max_seconds - self.elapsed_seconds()))),
            "invalid_retries_used": self.invalid_retries,
        }

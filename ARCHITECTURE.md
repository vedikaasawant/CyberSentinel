# ARCHITECTURE.md — CyberSentinel System Architecture

This document summarizes the implemented and target architecture defined in [docs/BLUEPRINT.md](docs/BLUEPRINT.md). Update this file whenever system behavior changes, and log any deviations in [docs/DECISIONS.md](docs/DECISIONS.md).

## 1. System Component & Data Flow Diagram

```
┌──────────────────────────── Windows laptop (local only, 127.0.0.1) ────────────────────────────┐
│                                                                                                 │
│  Collector process                 API + workers process (FastAPI)                              │
│  ┌──────────────┐  signed batches  ┌───────────────────────────────────────────────┐           │
│  │ file watcher │ ───────────────▶ │ Ingest ▶ Telemetry store ▶ Detector (rules)   │           │
│  │ proc poller  │   seq numbers    │                         │                     │           │
│  │ heartbeat    │                  │                         ▼                     │           │
│  └──────────────┘                  │            Incident manager (dedupe)          │           │
│        ▲                           │                         │ enqueue             │           │
│        │ watches                   │                         ▼                     │           │
│  ┌──────────────┐                  │  Agent job queue ▶ Agent worker               │           │
│  │ sandbox dir  │                  │   (LLM adapter ▷ tools ▷ Policy engine)       │           │
│  │ synthetic    │                  │        │               │            │         │           │
│  │ files        │ ◀── restore ──── │   Backup engine   Poster engine   Report gen  │           │
│  └──────────────┘   (approved)     │        │                                      │           │
│  ┌──────────────┐                  │   Approval service ◀──── human clicks         │           │
│  │ backup repo  │ ◀── write-once ─ │   Audit log (hash-chained) · SQLite           │           │
│  └──────────────┘                  └───────────────┬───────────────────────────────┘           │
│                                                    │ REST + SSE                                 │
│                                       React UI (Vite build served by FastAPI)                   │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
                 LLM provider (Gemini API or local Ollama): outbound only, synthetic data only
```

### Process Model & Rationale

- **Supervisor (`run.py`)**: Starts the FastAPI API/workers process on `127.0.0.1:8787` and launches the endpoint collector as a separate OS process. Serving the built React frontend from FastAPI avoids CORS complexity in production.
- **Collector Process (`collector/`)**: Runs independently so terminating it generates a genuine heartbeat silence (`R7`). Uses `watchdog` for file events, `psutil` for 1s process polling, and HMAC-SHA256 signed event batches with monotonic sequence numbers.
- **Single-Process Backend & Workers (`backend/app/`)**: FastAPI + Uvicorn + SQLAlchemy (SQLite WAL mode) + APScheduler + SQLite-backed `agent_jobs` queue. Avoids Redis/Celery overhead while preserving restart-safe job leases.

## 2. Agent Architecture

- **Design Stance**: Hybrid single bounded investigator agent (`pydantic-ai-slim` with typed tools) surrounded by deterministic services (detector, evidence scorer, policy engine, backup/restore engine, report facts builder).
- **Lifecycle State Machines**:
  - **Incident**: `NEW -> QUEUED -> INVESTIGATING -> RECOMMENDING -> AWAITING_APPROVAL -> EXECUTING -> VERIFYING -> RESOLVED` (with `CLOSED_BENIGN`, `AWAITING_APPROVAL -> RECOMMENDING` up to 2 re-proposals, and `-> NEEDS_HUMAN` guards).
  - **Investigation Run**: `QUEUED -> RUNNING -> PAUSED_APPROVAL -> RUNNING -> COMPLETED`, or `DEGRADED` / `BUDGET_EXHAUSTED` / `FAILED` / `CANCELLED`.
- **Completion Contract & Limits**: Max 14 steps, 120s wall clock, 60k input / 8k output tokens per run, 300k daily token budget, max 4 calls per tool (`verify_backup_integrity` max 3). `get_investigation_status` reports remaining contract items.
- **Tool Registry (`T01`–`T20`)**: Permission classes `R0` (read-only), `W1` (append-only notes/assessments), `P2` (proposals without side effects), `X3` (approval-gated execution). No tool accepts raw paths or commands, spawns subprocesses, deletes files, or kills processes.
- **Failure Handling & Baseline Mode**: 3 consecutive LLM failures open a 5-minute circuit breaker and transition the run to `DEGRADED`, where the deterministic baseline responder (`ANALYSIS_MODE=baseline` or fallback) completes the contract using the same tool functions.

## 3. Evidence-Reconciled Clean Recovery Ladder

Deterministic `assess_snapshot` scoring computes 7 weighted signals per `(file, snapshot)` pair:
- `T` (Temporal, weight 3): snapshot `completed_at` precedes `first_suspicious_at` minus safety margin (`max(2 * heartbeat_interval, snapshot_duration)`).
- `L` (Lineage, weight 3): matches prior snapshot hash or recorded benign change; excludes post-incident hashes.
- `S` (Structure, weight 2): format validation (`docx`/`xlsx` zip parts, `pdf` header/EOF, `csv`/`json` parse, `txt` UTF-8).
- `E` (Entropy, weight 1): within 0.5 bits/byte of type baseline (compressed types exempt).
- `X` (Extension, weight 1): name and extension match baseline.
- `H` (Monitoring health, weight 2): continuous heartbeats and no detection inside snapshot window.
- `D` (Delta sanity, weight 1): changed file count below anomaly threshold.

Verdicts: `suspect`, `unverified`, `likely_clean`, `verified_structural`. Weighted pass fraction is used for sorting only; overall confidence is ordinal (`low`, `medium`, `high`) with mandatory uncertainty statements.

## 4. Database Schema & Migrations

- **Engine**: SQLite with `PRAGMA foreign_keys = ON`, `journal_mode = WAL`, `busy_timeout = 5000`.
- **Identifiers & Time**: Sortable ULID strings for entity IDs; UTC ISO-8601 millisecond timestamps (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
- **Migrations**: Plain numbered `.sql` files in `backend/app/db/schema/` tracked in `schema_version` and applied atomically at startup.

## 5. API & Real-Time Design

- **REST API**: Prefixed at `/api/v1`, strict Pydantic v2 validation (`extra="forbid"`), loopback binding only, `Host` and `Origin` checks, `X-CS-Token` auth, and standardized error envelopes with `request_id`.
- **Real-Time Updates**: `GET /api/v1/stream` (`text/event-stream`) with 15s keepalives and an in-memory 500-event replay ring (`Last-Event-ID`). Payloads carry IDs and summaries; UI refetches details via REST.

## 6. Decisions Log

All architecture choices, package pins, and deviations from `docs/BLUEPRINT.md` are recorded in [docs/DECISIONS.md](docs/DECISIONS.md).

## 7. Current Status (M8)

As of Milestone M8, all core backend subsystems (`M1` SQLite WAL foundation, `M2` `SandboxFS` & separate endpoint collector, `M3` content-addressed backup/verification/restore engine, `M4` incident correlation & deterministic baseline, `M5` bounded Gemini/Pydantic AI investigator, `M6` human-gated approval workflow & verified recovery, `M7` Awareness Poster Studio with safety filtering, approval gating, SVG/HTML export & simulated local inbox) and the complete React 19 + Tailwind 4 + Recharts + TanStack Query frontend (`M8`: 10 views served directly by FastAPI via `frontend/dist/` with URL `#token=` bootstrap and authenticated SSE live synchronization) are implemented and verified. Final M9 end-to-end hardening/regression tests and M10 demo/presentation scripts follow next.

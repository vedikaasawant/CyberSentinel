# IMPLEMENTATION_PLAN.md — CyberSentinel Milestone Tracker

Primary source of truth: [docs/BLUEPRINT.md](docs/BLUEPRINT.md) (Sections 14, 15, and 17).
Deviations and dependency decisions: [docs/DECISIONS.md](docs/DECISIONS.md).

## Milestone Status (M0–M10)

| Milestone | Title | Status | Date | Commit | Tag | Verification Report |
| --- | --- | --- | --- | --- | --- | --- |
| M0 | Repository and environment setup | `verified` | 2026-12-05 | `c3fbe24` | `m0-verified` | [M0_VERIFICATION.md](docs/milestones/M0_VERIFICATION.md) |
| M1 | Database, backend and application foundation | `verified` | 2026-12-05 | `5ec6cf6` | `m1-verified` | [M1_VERIFICATION.md](docs/milestones/M1_VERIFICATION.md) |
| M2 | Endpoint collector and detection engine | `verified` | 2026-12-05 | committed on `main` | `m2-verified` | [M2_VERIFICATION.md](docs/milestones/M2_VERIFICATION.md) |
| M3 | Backup, verification and restoration engine | `not_started` | — | — | — | — |
| M4 | Incident management and evidence collection | `not_started` | — | — | — | — |
| M5 | Functional AI agent and tool calling | `not_started` | — | — | — | — |
| M6 | Approval workflow and secure action execution | `not_started` | — | — | — | — |
| M7 | Awareness poster studio | `not_started` | — | — | — | — |
| M8 | Complete frontend and real-time integration | `not_started` | — | — | — | — |
| M9 | Testing, evaluation and security hardening | `not_started` | — | — | — | — |
| M10 | Demo preparation and documentation | `not_started` | — | — | — | — |

## Current Milestone: M2 — Endpoint Collector and Detection Engine (Verified)

**Objective:** Genuine user-mode endpoint telemetry (`watchdog`, `psutil`, heartbeat), `SandboxFS` boundary enforcement, synthetic sandbox generator, HMAC-authenticated idempotent ingest, FIM baseline scanner, deterministic rules `R1`–`R8`, and safe reversible scenario simulator.

### M2 Tasks & Acceptance Criteria

- [x] `SandboxFS` boundary validation, Windows reparse-point checks, `GetFinalPathNameByHandleW` handle check, and 30 adversarial/junction/static tests
- [x] Deterministic synthetic generator (`lab/make_sandbox.py`, 30 files across `.txt`, `.csv`, `.json`, `.docx`, `.xlsx`, `.pdf`, `.canary_*`)
- [x] Separate collector process (`collector/main.py`, `watcher.py`, `process_poll.py`, `heartbeat.py`, `sender.py`) with bounded spool & sequence persistence
- [x] HMAC-SHA256 `POST /api/v1/ingest/batch` (empty `401` on bad sig, schema validation, sanitization, replay idempotency) & endpoint/scope APIs
- [x] FIM baseline scanner (`baseline.py`) with graceful locked-file skipping
- [x] Deterministic detection rules `R1`–`R8` + 1s background heartbeat watchdog (`R7`)
- [x] Safe reversible simulator (`lab/simulate.py`, `S01`–`S10`, `--undo`)
- [x] Live collector subprocess E2E + scenario measurements recorded in [M2_VERIFICATION.md](docs/milestones/M2_VERIFICATION.md)
- [x] Commit `M2: Endpoint collector and detection engine` and tag `m2-verified`

## Risks, Open Questions & Scope Priority

- **Time Constraint Strategy (Blueprint Section 17.2):** Prioritize the complete reliable end-to-end workflow (`M0`–`M8` MVP cut: Overview, reduced Endpoints, Incidents, Investigation workspace, Backup & Recovery, reduced Awareness Studio, Approvals, reduced Reports, Audit Log) over optional enterprise extras (`restic` adapter, `Sysmon` adapter, rule tuning UI, campaign analytics, server-side Playwright PDF).
- **Mandatory Non-Cut Controls:** `SandboxFS`, approval enforcement + `plan_hash`, deterministic verification, hash-chained audit log, deterministic Baseline mode, and honest limitations must never be cut.

## Deviations Log

See [docs/DECISIONS.md](docs/DECISIONS.md) for full technical justifications:
1. **D-001 (2026-12-05):** Installed Python 3.12.10 user-locally alongside existing Python 3.10.11 because core blueprint packages (`pydantic-ai-slim`, `fastapi`, `sqlalchemy`, `pydantic-settings`, `watchdog`, `fpdf2`, `python-ulid`, `pre-commit`) require `Python >=3.11` and stdlib `tomllib`.
2. **D-002 (2026-12-05):** Installed Node.js `v26.14.0` LTS user-locally (resolving Blueprint A1's "Node 20" note vs Section 12.2's "Node.js current LTS") because `react-router@8.5.3`, `vitest@5.1.2`, and `jsdom@31.0.1` require `Node >=22.22.2` / `>=26.0.0`.
3. **D-003 (2026-12-05):** Selected `detect-secrets` + `.pre-commit-config.yaml` for Windows pre-commit secret scanning (with optional `.gitleaks.toml` support) because `detect-secrets` runs natively inside `.venv` without external Go binaries.
4. **D-004 (2026-12-05):** Included `backend/app/approvals/` alongside Section 12.1 directories to align with Section 14 M6 (`approvals/service.py`).

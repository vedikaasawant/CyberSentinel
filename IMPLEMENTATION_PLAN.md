# IMPLEMENTATION_PLAN.md — CyberSentinel Milestone Tracker

Primary source of truth: [docs/BLUEPRINT.md](docs/BLUEPRINT.md) (Sections 14, 15, and 17).
Deviations and dependency decisions: [docs/DECISIONS.md](docs/DECISIONS.md).

## Milestone Status (M0–M10)

| Milestone | Title | Status | Date | Commit | Tag | Verification Report |
| --- | --- | --- | --- | --- | --- | --- |
| M0 | Repository and environment setup | `verified` | 2026-12-05 | `c3fbe24` | `m0-verified` | [M0_VERIFICATION.md](docs/milestones/M0_VERIFICATION.md) |
| M1 | Database, backend and application foundation | `verified` | 2026-12-05 | `5ec6cf6` | `m1-verified` | [M1_VERIFICATION.md](docs/milestones/M1_VERIFICATION.md) |
| M2 | Endpoint collector and detection engine | `verified` | 2026-12-05 | `199ed9d` | `m2-verified` | [M2_VERIFICATION.md](docs/milestones/M2_VERIFICATION.md) |
| M3 | Backup, verification and restoration engine | `verified` | 2026-12-05 | `d650d40` | `m3-verified` | [M3_VERIFICATION.md](docs/milestones/M3_VERIFICATION.md) |
| M4 | Incident management and evidence collection | `verified` | 2026-12-05 | committed on `main` | `m4-verified` | [M4_VERIFICATION.md](docs/milestones/M4_VERIFICATION.md) |
| M5 | Functional AI agent and tool calling | `not_started` | — | — | — | — |
| M6 | Approval workflow and secure action execution | `not_started` | — | — | — | — |
| M7 | Awareness poster studio | `not_started` | — | — | — | — |
| M8 | Complete frontend and real-time integration | `not_started` | — | — | — | — |
| M9 | Testing, evaluation and security hardening | `not_started` | — | — | — | — |
| M10 | Demo preparation and documentation | `not_started` | — | — | — | — |

## Current Milestone: M4 — Incident Management and Evidence Collection (Verified)

**Objective:** Transactional detection correlation & deduplication, lifecycle state guards, provenance-tagged multi-source evidence collection, rename/modify affected-file lineage, deterministic timeline, persistent investigation queue with crash recovery, deterministic baseline responder (`S01`–`S12` recorded), factual report generation, and incident REST + SSE APIs.

### M4 Tasks & Acceptance Criteria

- [x] Incident correlation (`dedupe.py`, `severity.py`, `manager.py`) preventing duplicate open incidents (`ux_inc_open_dedupe`, `S18`, concurrent race tests) and escalating severity deterministically
- [x] Multi-source provenance-tagged evidence collection (`evidence.py`), taint flagging, strict process non-attribution, and `directly_affected` vs `potentially_affected` lineage tracking
- [x] Deterministic chronological timeline builder (`timeline.py`) from persisted timestamps
- [x] Persistent investigation queue (`queue.py`, `worker.py`) with 150 s leases, bounded retries, duplicate job suppression, and startup crash recovery
- [x] Zero-LLM deterministic baseline (`baseline.py`) and factual report builder (`reports/facts.py`) reusing `assess_snapshot` with explicit uncertainties and pending `approval_requests`
- [x] Incident, evidence, timeline, affected-file, recommendation, investigation, and report APIs (`incidents.py`) + SSE lifecycle events (no open restore route)
- [x] M3 scoring (`31 suspect`) and `rto_s` (`76.3 ms` selective restore) clarification + `S01`–`S12` baseline & live M4 E2E results recorded in [M4_VERIFICATION.md](docs/milestones/M4_VERIFICATION.md)
- [x] Commit `M4: Incident management and evidence collection` and tag `m4-verified`

## Risks, Open Questions & Scope Priority

- **Time Constraint Strategy (Blueprint Section 17.2):** Prioritize the complete reliable end-to-end workflow (`M0`–`M8` MVP cut: Overview, reduced Endpoints, Incidents, Investigation workspace, Backup & Recovery, reduced Awareness Studio, Approvals, reduced Reports, Audit Log) over optional enterprise extras (`restic` adapter, `Sysmon` adapter, rule tuning UI, campaign analytics, server-side Playwright PDF).
- **Mandatory Non-Cut Controls:** `SandboxFS`, approval enforcement + `plan_hash`, deterministic verification, hash-chained audit log, deterministic Baseline mode, and honest limitations must never be cut.

## Deviations Log

See [docs/DECISIONS.md](docs/DECISIONS.md) for full technical justifications:
1. **D-001 (2026-12-05):** Installed Python 3.12.10 user-locally alongside existing Python 3.10.11 because core blueprint packages (`pydantic-ai-slim`, `fastapi`, `sqlalchemy`, `pydantic-settings`, `watchdog`, `fpdf2`, `python-ulid`, `pre-commit`) require `Python >=3.11` and stdlib `tomllib`.
2. **D-002 (2026-12-05):** Installed Node.js `v26.14.0` LTS user-locally (resolving Blueprint A1's "Node 20" note vs Section 12.2's "Node.js current LTS") because `react-router@8.5.3`, `vitest@5.1.2`, and `jsdom@31.0.1` require `Node >=22.22.2` / `>=26.0.0`.
3. **D-003 (2026-12-05):** Selected `detect-secrets` + `.pre-commit-config.yaml` for Windows pre-commit secret scanning (with optional `.gitleaks.toml` support) because `detect-secrets` runs natively inside `.venv` without external Go binaries.
4. **D-004 (2026-12-05):** Included `backend/app/approvals/` alongside Section 12.1 directories to align with Section 14 M6 (`approvals/service.py`).

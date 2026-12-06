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
| M4 | Incident management and evidence collection | `verified` | 2026-12-05 | `3d7588f` | `m4-verified` | [M4_VERIFICATION.md](docs/milestones/M4_VERIFICATION.md) |
| M5 | Functional AI agent and tool calling | `verified` | 2026-12-05 | `7cdf11c` | `m5-verified` | [M5_VERIFICATION.md](docs/milestones/M5_VERIFICATION.md) |
| M6 | Approval workflow and secure action execution | `verified` | 2026-12-05 | `bd85d5d` | `m6-verified` | [M6_VERIFICATION.md](docs/milestones/M6_VERIFICATION.md) |
| M7 | Awareness poster studio | `verified` | 2026-12-06 | `639bb3c` | `m7-verified` | [M7_VERIFICATION.md](docs/milestones/M7_VERIFICATION.md) |
| M8 | Complete frontend and real-time integration | `verified` | 2026-12-06 | `129af19` | `m8-verified` | [M8_VERIFICATION.md](docs/milestones/M8_VERIFICATION.md) |
| M9 | Testing, evaluation and security hardening | `verified` | 2026-12-06 | committed on `main` | `m9-verified` | [M9_VERIFICATION.md](docs/milestones/M9_VERIFICATION.md) |
| M10 | Demo preparation and documentation | `in_progress` | — | — | — | — |

## Current Milestone: M9 — Testing, Evaluation and Security Hardening (Verified)

**Objective:** Verify all M8 frontend/overview/report/lab endpoints, essential failure & security controls (unauthorized tokens/Origins, tampered `plan_hash`, rejected/duplicate approvals, `LAB_MODE` gate, tainted S17 telemetry), and full 4-pillar workflow end-to-end across both offline regression tests and a live Gemini showcase.

### M9 Tasks & Acceptance Criteria

- [x] M9 integration & hardening tests (`backend/tests/integration/test_m9_api_and_workflow.py`)
- [x] Full `scripts/test.ps1` regression (`ruff`, `85` offline pytest tests, `tsc`, `vitest`) + `pip check` + `vite build`
- [x] Final live Gemini 4-pillar end-to-end verification recorded in [M9_VERIFICATION.md](docs/milestones/M9_VERIFICATION.md)
- [x] Commit `M9: Testing, evaluation and security hardening` and tag `m9-verified`

## Risks, Open Questions & Scope Priority

- **Time Constraint Strategy (Blueprint Section 17.2):** Prioritize the complete reliable end-to-end workflow (`M0`–`M8` MVP cut: Overview, reduced Endpoints, Incidents, Investigation workspace, Backup & Recovery, reduced Awareness Studio, Approvals, reduced Reports, Audit Log) over optional enterprise extras (`restic` adapter, `Sysmon` adapter, rule tuning UI, campaign analytics, server-side Playwright PDF).
- **Mandatory Non-Cut Controls:** `SandboxFS`, approval enforcement + `plan_hash`, deterministic verification, hash-chained audit log, deterministic Baseline mode, and honest limitations must never be cut.

## Deviations Log

See [docs/DECISIONS.md](docs/DECISIONS.md) for full technical justifications:
1. **D-001 (2026-12-05):** Installed Python 3.12.10 user-locally alongside existing Python 3.10.11 because core blueprint packages (`pydantic-ai-slim`, `fastapi`, `sqlalchemy`, `pydantic-settings`, `watchdog`, `fpdf2`, `python-ulid`, `pre-commit`) require `Python >=3.11` and stdlib `tomllib`.
2. **D-002 (2026-12-05):** Installed Node.js `v26.14.0` LTS user-locally (resolving Blueprint A1's "Node 20" note vs Section 12.2's "Node.js current LTS") because `react-router@8.5.3`, `vitest@5.1.2`, and `jsdom@31.0.1` require `Node >=22.22.2` / `>=26.0.0`.
3. **D-003 (2026-12-05):** Selected `detect-secrets` + `.pre-commit-config.yaml` for Windows pre-commit secret scanning (with optional `.gitleaks.toml` support) because `detect-secrets` runs natively inside `.venv` without external Go binaries.
4. **D-004 (2026-12-05):** Included `backend/app/approvals/` alongside Section 12.1 directories to align with Section 14 M6 (`approvals/service.py`).
5. **D-012 (2026-12-05):** Selected `gemini-3.5-flash-lite` as `config/default.toml` `llm_model` default (`LLM_MODEL` still overridable in `.env`), added SQLite pool checkout `PRAGMA query_only = OFF` reset + per-retry step reset (`reset_for_retry()`), and mapped unresolved M5 `resolved` calls cleanly to `needs_human`.
6. **D-013 (2026-12-05):** Kept `approval_requests.plan_json` strictly canonical (`{incident_id, sandbox_root, items}`) matching `plan_hash` across baseline and agent plans (`alternates`/`mixed_snapshots` returned separately), and rotated `CS_COLLECTOR_SECRET` cleanly in `.env`.

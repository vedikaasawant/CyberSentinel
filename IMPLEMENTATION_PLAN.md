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
| M5 | Functional AI agent and tool calling | `verified` | 2026-12-05 | committed on `main` | `m5-verified` | [M5_VERIFICATION.md](docs/milestones/M5_VERIFICATION.md) |
| M6 | Approval workflow and secure action execution | `not_started` | — | — | — | — |
| M7 | Awareness poster studio | `not_started` | — | — | — | — |
| M8 | Complete frontend and real-time integration | `not_started` | — | — | — | — |
| M9 | Testing, evaluation and security hardening | `not_started` | — | — | — | — |
| M10 | Demo preparation and documentation | `not_started` | — | — | — | — |

## Current Milestone: M5 — Functional AI Agent and Tool Calling (Verified)

**Objective:** Live Gemini Flash provider integration (`LLM_MODEL` configurable, `gemini-3.5-flash-lite` default), complete 20-tool typed registry (`T01`–`T20`) with `PRAGMA query_only = ON` enforcement for `R0` reads, independent policy engine (evidence grounding, severity floor/delta/critical clamp, S05 mixed-snapshot validation, zero unapproved restore execution), bounded Pydantic AI runtime (`14` steps / `120s` / `60k in` / `8k out` / `300k/day`), 3-failure circuit breaker with deterministic baseline fallback, and complete `S17` (`I1`–`I12`) injection resilience.

### M5 Tasks & Acceptance Criteria

- [x] Configurable Gemini provider (`backend/app/agent/llm/gemini.py`) + non-mandatory Ollama check (`ollama.py`) + 3-failure / 5-min circuit breaker (`circuit.py`) + deterministic `FunctionModel` `FakeLLM` suite (`fake.py`)
- [x] Full 20-tool typed registry (`T01`–`T20`, `extra="forbid"`, `PRAGMA query_only` on `R0`, persistent `agent_tool_calls`, `T17` blocked prior to M6 approval)
- [x] Independent policy guards (`policy.py`), budget enforcement (`budgets.py`), 7-item completion contract (`contract.py`), and bounded state/context (`state.py`)
- [x] Bounded Pydantic AI runtime (`runtime.py`), retry backoff + fallback (`degraded`/`budget_exhausted` -> `baseline`/`mixed`), `GET /investigations/{id}/steps`, `GET /llm/status`, updated `GET /agent/status`, and `mode='agent'` enabled on `POST /incidents/{id}/reinvestigate`
- [x] Offline test suite (`test_agent_tools_and_policy.py`, `test_agent_runtime_and_fallback.py`, `test_injection_suite_s17.py` `I1`–`I12` + static AST no-`subprocess`/`shutil` check) passing under `./scripts/test.ps1`
- [x] Live Gemini API verification (`models.list()`, smoke probe, real collector S01 ransomware + S08 benign E2E tests via `@pytest.mark.live`, and Baseline-vs-AI comparison recorded honestly in [M5_VERIFICATION.md](docs/milestones/M5_VERIFICATION.md))
- [x] Commit `M5: Functional AI agent and tool calling` and tag `m5-verified`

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

# AGENTS.md — CyberSentinel Coding Agent Instructions

CyberSentinel is a local-first, educational cyber resilience platform unifying user-mode endpoint monitoring, an autonomous bounded AI investigator, verifiable snapshot backup/recovery, and incident-bound awareness posters.
The primary source of truth for all architecture, schema, API, UI, security, and milestone specifications is [docs/BLUEPRINT.md](docs/BLUEPRINT.md).
Do not change the selected technology stack or architecture without a genuine technical blocker documented in [docs/DECISIONS.md](docs/DECISIONS.md) and explicit user approval.

## Hard Rules (Never Violate)

1. Work milestone by milestone, `M0` to `M10` as defined in `docs/BLUEPRINT.md` Section 14. Build only the current milestone.
2. Implement real functionality. No hard-coded dashboard values, mock metrics, fake statuses, or scripted animations in product code. Synthetic data is allowed only in `lab/`, `eval/`, and test fixtures. Missing metrics render an em dash (`—`).
3. After finishing a milestone, run `./scripts/test.ps1`, the milestone acceptance checks, and manual checks. Record exact commands, exit codes, and real output in `docs/milestones/Mx_VERIFICATION.md`.
4. Never claim a milestone or feature is complete, working, or passing unless executed and observed in the current session. Mark unexecuted checks explicitly as unverified.
5. If a test fails, fix the root cause. Never weaken, delete, skip, or special-case tests to pass.
6. Commit each verified milestone with `Mx: <title>`, tag `mx-verified`, update `IMPLEMENTATION_PLAN.md` and `ARCHITECTURE.md` if behaviour changed, then STOP and wait for explicit approval.
7. Mandatory security boundaries: all file I/O inside sandbox/backup goes through `SandboxFS`; no shell execution or subprocesses in agent/tool code; no tool accepts paths or commands; no tool deletes files, kills processes, or overwrites backup objects; restores require a valid approved request with recomputed `plan_hash`; telemetry and model prose are untrusted; never describe the backup repository as immutable or ransomware-proof.
8. Secrets: never read, print, log, echo, or commit `.env` or API keys. Use `.env.example` for placeholders. Outbound network only for package installation and the configured LLM provider.
9. Never run commands that modify files outside this repository, `./data/`, or `CS_SANDBOX_ROOT` (`C:/CyberSentinelLab/sandbox`).

## Repository Map

- `run.py` — Single-command supervisor starting API/workers and separate collector process.
- `config/default.toml` — Non-secret default limits, intervals, and thresholds.
- `docs/` — `BLUEPRINT.md`, `DECISIONS.md`, and `milestones/Mx_VERIFICATION.md`.
- `scripts/` — PowerShell automation (`setup.ps1`, `dev.ps1`, `test.ps1`, `demo-prep.ps1`, `reset-lab.ps1`).
- `backend/app/` — FastAPI application (`main.py`, `deps.py`, `settings.py`), `db/`, `core/`, `sandbox/`, `ingest/`, `detect/`, `incidents/`, `approvals/`, `backup/`, `agent/`, `awareness/`, `reports/`, `api/`.
- `backend/tests/` — `unit/`, `integration/`, `security/`, `scenarios/`, `conftest.py`.
- `collector/` — Separate endpoint telemetry process (`watcher.py`, `process_poll.py`, `heartbeat.py`, `baseline_scan.py`, `sender.py`).
- `lab/` — Seeded synthetic document generator (`make_sandbox.py`), reversible simulator (`simulate.py`), and `scenarios/`.
- `eval/` — Reproducible agent-vs-baseline evaluation harness (`run_scenarios.py`, `rubric.md`, `results/`).
- `frontend/` — React + Vite + TypeScript + Tailwind UI (`src/app/`, `routes/`, `components/`, `features/`, `lib/`, `styles/`).
- `data/` — Gitignored runtime state (`cybersentinel.db`, `backup_repo/`, `quarantine/`, `logs/`, `.api_token`).

## Commands (PowerShell)

- Setup: `./scripts/setup.ps1`
- Run (production build): `python run.py`
- Dev (API + Vite HMR): `./scripts/dev.ps1`
- Test & Lint: `./scripts/test.ps1`
- Lint / Format: `.venv\Scripts\ruff.exe check backend collector lab eval run.py` and `ruff format --check`
- Demo prep / Reset: `./scripts/demo-prep.ps1` and `./scripts/reset-lab.ps1`
- Eval harness: `python eval/run_scenarios.py --mode agent` / `--mode baseline`

## Coding & Testing Standards

- Python 3.12+ with strict type hints on all Python code; `ruff` clean; small single-purpose functions.
- All file operations under sandbox/repo must use `SandboxFS`; no subprocess calls outside supervisor (`run.py`) and lab simulator.
- Pydantic v2 models (`extra="forbid"`) for all API and tool schemas.
- Telemetry-derived strings must be sanitized and carried in `*_untrusted` fields with `tainted` tracking.
- Tests span `unit`, `integration`, `security`, and `scenarios`. Use `FakeLLM` for deterministic CI; mark real LLM tests `@pytest.mark.live` (excluded by default).

## Git Rules

- One commit per verified milestone (`Mx: <title>`) and annotated/lightweight tag `mx-verified`.
- Never commit `data/`, `.env`, `.venv/`, `node_modules/`, or `C:/CyberSentinelLab/`.
- Pre-commit secret scanning (`detect-secrets` / hook) must pass before committing.

## Current Milestone & Status

- **Current Milestone:** M4 — Incident management and evidence collection (`not_started` — awaiting user approval)
- **Last Verified Milestone:** M3 — Backup, verification and restoration engine (`verified`, tag `m3-verified`)

## Forbidden Actions

- Deleting files outside sandbox or `repo/tmp/` housekeeping.
- Executing shell commands from agent tools or API routes.
- Printing, logging, or committing `.env` or secret tokens.
- Writing project/runtime data outside the repo, `./data/`, or `CS_SANDBOX_ROOT`.
- Hardcoding metrics, bypassing approvals, or weakening failing tests.

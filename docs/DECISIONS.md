# docs/DECISIONS.md — Architecture & Implementation Decisions Log

Every deviation, dependency pin rationale, and blueprint clarification is recorded here per [docs/BLUEPRINT.md](BLUEPRINT.md) Section 18.1.

## D-001 — Python 3.12.10 User-Local Installation Alongside Python 3.10.11 (2026-12-05)

- **Context:** The workstation had `Python 3.10.11` installed, while Blueprint Section 0.3 (A1) and Section 12.2 specify `Python 3.12`.
- **Verification:** PyPI metadata checks showed current releases of `pydantic-ai-slim`, `fastapi`, `uvicorn`, `sqlalchemy`, `pydantic-settings`, `python-ulid`, `watchdog`, `fpdf2`, and `pre-commit` all declare `Requires-Python >=3.11`, and `tomllib` (for `config/default.toml`) is stdlib in Python 3.11+.
- **Decision:** Installed official `Python 3.12.10` (64-bit) user-locally into `%LocalAppData%\Programs\Python\Python312` (`InstallAllUsers=0`) without removing Python 3.10.11. Project `.venv` uses Python 3.12.10.

## D-002 — Node.js v26.14.0 LTS User-Local Installation (2026-12-05)

- **Context:** Blueprint Section 0.3 (A1) mentions `Node 20`, whereas Section 12.2 specifies `Node.js current LTS`. No Node.js runtime was installed on the workstation.
- **Verification:** Current `nodejs.org` LTS is `v26.14.0` (Lithium). Current npm registry packages `react-router@8.5.3` (`>=22.22.0`), `vitest@5.1.2` (`^22.12.0 || ^24.0.0 || >=26.0.0`), and `jsdom@31.0.1` (`^22.22.2 || ^24.15.0 || >=26.0.0`) reject Node 20.
- **Decision:** Installed official `Node.js v26.14.0` win-x64 zip (SHA-256 verified against `SHASUMS256.txt`) user-locally into `%LocalAppData%\Programs\nodejs` and appended to User `PATH`, avoiding administrator elevation prompts.

## D-003 — Pre-Commit Secret Scanning with `detect-secrets` (2026-12-05)

- **Context:** Blueprint Section 13.9 recommends a secret scanner such as `gitleaks` in the pre-commit hook. `gitleaks` is not pre-installed on this Windows workstation.
- **Decision:** Configured `.pre-commit-config.yaml` using `detect-secrets` (Python-native inside `.venv`) plus `.secrets.baseline`, alongside `.gitignore` enforcement for `.env`, `data/`, and tokens.

## D-004 — `backend/app/approvals/` Package Directory (2026-12-05)

- **Context:** Blueprint Section 12.1 omits `approvals/` in the directory tree, while Section 14 M6 explicitly specifies `approvals/service.py`.
- **Decision:** Added `backend/app/approvals/` as a dedicated module directory in M0 so M6 aligns cleanly without restructuring.

## D-005 — Tailwind CSS v4 Vite Integration (2026-12-05)

- **Context:** `tailwindcss@4.3.5` pairs natively with `@tailwindcss/vite` using CSS `@import "tailwindcss";` and `@theme` tokens (`src/styles/tokens.css`), while Section 12.1 also lists `tailwind.config.ts`.
- **Decision:** Use `@tailwindcss/vite` + `src/styles/tokens.css` (preserving `tailwind.config.ts` / `@config` compatibility if needed) so all blueprint colour/typography tokens (`#F6F7F9`, `#1F4E79`, `IBM Plex Sans`, `IBM Plex Mono`) render cleanly in Vite 8.

## D-006 — Blueprint Gap Notes & Deferred Clarifications for M1–M6

- **Schema ordering (`001_init.sql`):** In Blueprint Section 9.2, `incident_evidence` references `agent_tool_calls(id)` which appears in Section 9.3. At M1, `001_init.sql` will define `agent_tool_calls` before `incident_evidence` (or keep valid FK ordering) so strict schema creation succeeds cleanly.
- **Health endpoint path:** Section 10.1 states `/api/v1` base path and Section 10.2 lists `GET /health`. In M0, we expose `GET /api/v1/health` (canonical) and `GET /health` (convenience alias returning the same JSON payload) so both `http://127.0.0.1:8787/api/v1/health` and `/health` work seamlessly.
- **Pinned M0 versions:** Exact frozen versions are recorded in `requirements.lock` and `frontend/package-lock.json` after M0 smoke verification.

## D-007 — Verified Node.js v26.14.0 Release Channel & Dependency Compatibility (2026-12-05)

- **Context:** Verified installed Node.js `v26.14.0` directly against `https://nodejs.org/dist/index.json` rather than assuming release status.
- **Observed Metadata:** `"version": "v26.14.0"`, `"date": "2026-11-30"`, `"lts": "Lithium"`, `"security": false`.
- **Verification:** `pip check` reported `No broken requirements found.` and frontend `tsc --noEmit`, `vite build`, and `vitest run` all succeeded with pinned dependencies untouched.

## D-008 — M1 Mutating Origin Enforcement & Seeded ULID Recipients (2026-12-05)

- **Origin enforcement:** Mutating token-authenticated routes (`POST`, `PUT`, `PATCH`, `DELETE`) require an explicit `Origin` header matching loopback (`http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>`, plus `:5173` in `dev` mode), returning `403 E_FORBIDDEN_ORIGIN` if missing or mismatched. Collector `/api/v1/ingest/batch` (M2) will authenticate via `X-CS-Signature` HMAC rather than browser `Origin`.
- **Seeded recipients:** Synthetic recipients use valid deterministic 26-char Crockford Base32 ULIDs (`01JCYBERSENT1NE1REC0000001`–`...5`) so strict ULID validation applies uniformly across seeded and runtime rows.

## D-009 — M2 Windows `watchdog` Atomic-Replace Handling, Deterministic `.xlsx`, & `R1` Content-Modifying Renames (2026-12-05)

- **Windows atomic replace (`collector/watcher.py` & `r1_mass_modify.py`):** On Windows, `os.replace(tmp, target)` emits `on_moved(.cs_tmp -> target)` and often a transient `on_deleted(target)` before rapid rename in `S01`. `SandboxWatchHandler` tracks a 2-second `_recently_deleted` metadata cache so `sha256_before` and `entropy_before` are preserved accurately, and `R1` counts both `file_modify` and content-modifying `file_rename` (`sha256 != sha256_before`, using `file_baselines` fallback) without triggering on pure renames (`S02`).
- **Deterministic `.xlsx` ZIP headers (`lab/make_sandbox.py`):** Minimal valid OOXML `.xlsx` packages are built via stdlib `zipfile.ZipInfo` with a fixed timestamp `(2026, 12, 5, 0, 0, 0)` so repeated seeded runs produce byte-identical SHA-256 hashes without adding an `openpyxl` dependency.
- **Reversible entropy simulation (`lab/simulate.py`):** `S01` and `S03` use deterministic SHA-256 XOR keystream transformation (instead of single-byte XOR, which preserves Shannon entropy) so files genuinely exceed `7.2` bits/byte and `--undo` restores exact original hashes.
- **`S08` pacing observation:** Modifying 20 low-entropy text files at `1.4s` intervals puts 8 files inside a `9.8s` window and honestly triggers `R1`; pacing at `1.6s` (`<8` files per `10s`) produces `[]` detections, while fast benign bursts will be classified `benign_bulk_change` in M4/M5.

## D-010 — M3 Clean-Point Baseline Fallback & Approval-Gated Restore Scope (2026-12-05)

- **`S12` pre-transformed file entropy fallback (`backend/app/backup/scoring.py`):** When a synthetic text/structured file (`txt`, `md`, `csv`, `json`) is already encrypted or corrupted before the initial FIM baseline and first snapshot are captured, `file_baselines.entropy` reflects the already-high ciphertext entropy (~`7.9`). When stored baseline entropy exceeds `5.5` for a normally low-entropy format, `assess_snapshot` compares against `TYPE_ENTROPY_BASELINES` (`txt: 4.75`, `md: 4.75`, `csv: 4.70`, `json: 4.70`) so both structural validation (`S`) and entropy deviation (`E`) fail and the file scores `suspect`.
- **Internal/approval-gated restore boundary (`backend/app/api/routers/backups.py`, `backend/app/backup/restore.py`):** Per M3 security constraints, `backups.py` exposes snapshot inspection, backup triggers, verification triggers, and schedule CRUD, with **no** unrestricted HTTP restore endpoint. `execute_authorized_restore` enforces a 7-point pre-authorized approval token/hash check (`plan_hash`, `consumed` atomic guard) ready for M6 approval routes.

## D-011 — M4 Burst-Settle Scheduling Delay & Non-Destructive Multi-Batch Handling (2026-12-05)

- **2-second initial `investigate` burst settle delay (`backend/app/incidents/manager.py`):** Live collector runs flush file events in ~1 s batches, so a 15-file `S01` burst can span 2 batches (~1.5 s). Setting `run_after = now + 2s` for new `endpoint_activity` `investigate` jobs allows the ongoing burst to finish ingesting before `InvestigationWorker` runs deterministic baseline triage (`baseline_done_s = 4.765s`, well below the 15 s detection SLA), capturing all 15 directly affected files in the initial recovery plan instead of only the first batch.
- **Residual stagger limitation (`20s` debounce):** If additional events for an already-open incident arrive between 2 s and 20 s *without* raising severity or adding a new rule family, Blueprint Section 8.3's 20 s re-investigation debounce keeps `/affected-files` updated while postponing re-proposal until explicit operator `/reinvestigate` or a qualifying severity/family escalation.
- **`mode='agent'` guard in M4 (`backend/app/api/routers/incidents.py`):** `POST /api/v1/incidents/{id}/reinvestigate` with `mode='agent'` returns `422 E_MODE_UNAVAILABLE` until the bounded Pydantic AI investigator is implemented in M5.

## D-012 — M5 Flash Model Default, Retry Budget Isolation, & Read-Only Pool Reset (2026-12-05)

- **Default `llm_model` selection (`config/default.toml`, `backend/app/settings.py`):** Live probing against the authenticated Gemini Developer API (`models.list()`, `pydantic-ai-slim==2.79.0`, `google-genai==2.34.0`) showed `gemini-2.5-flash` and `gemini-2.5-flash-lite` retired/returning `404 ModelNotFoundError` (2026-12-01 cutoff), `gemini-3.5-flash` hitting `25.8s ReadTimeout` under the 18-tool schema payload, and `gemini-3.8-flash` hitting 503 high-demand / 429 quota limits at `33.5s`, whereas **`gemini-3.5-flash-lite`** completed structured 18-tool turns in **`2.71s`** (`~28k–35k` input tokens total across 4–5 batched turns). `config/default.toml` sets `llm_model = "gemini-3.5-flash-lite"` and `llm_timeout_s = 45` while keeping `LLM_MODEL` overridable via `.env`.
- **SQLite pool read-only isolation (`backend/app/db/session.py`):** SQLAlchemy connection pooling could hand out a pooled connection still carrying `PRAGMA query_only = ON` after a `readonly_session` context exit if connection reset occurred implicitly. Attaching an Engine `checkout` listener (`PRAGMA query_only = OFF`) alongside raw cursor reset in `readonly_session.__exit__` guarantees read-only enforcement for `R0` tools without poisoning subsequent write transactions (`agent_tool_calls`, `llm_calls`).
- **Retry state reset & unresolved investigation guard (`backend/app/agent/budgets.py`, `runtime.py`, `write_tools.py`):** Restarting `agent.run(prompt_text)` after a transient `503` without clearing per-attempt `steps_used` and `seen_call_hashes` self-blocked Turn 1 tools and stole step budget from the retry. `AgentBudgetTracker.reset_for_retry()` resets per-attempt step/dedupe counters while preserving `total_steps_logged` and wall-clock/daily-token limits; additionally, `finalize_incident` routes `job_type='investigate'` calls with `close_reason='resolved'` to `needs_human` unless classification is `benign_bulk_change` or a recovery proposal is pending (`awaiting_approval`).

## D-013 — M6 Canonical `approval_requests.plan_json` Separation & Secret Rotation (2026-12-05)

- **Canonical approval plan purity (`backend/app/agent/baseline.py`, `backend/app/agent/policy.py`):** `execute_authorized_restore` and `decide_approval` recompute `canonical_sha256(json.loads(approval_requests.plan_json))` and compare against `plan_hash` and live DB rows. Appending display metadata (`"alternates"`, `"mixed_snapshots"`) onto `approval_requests.plan_json` after hashing caused plan-hash mismatches; separating `canonical_plan_json` (`{incident_id, sandbox_root, items}`) for `approval_requests` while retaining display metadata on `recovery_recommendations` / tool envelopes preserves API compatibility and guarantees exact canonical hash equality across both baseline and agent proposals.
- **Collector HMAC rotation:** Replaced the previously exposed `CS_COLLECTOR_SECRET` in local `.env` with a freshly generated 43-character random secret without logging or committing credentials.

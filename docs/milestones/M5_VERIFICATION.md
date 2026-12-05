# M5 Verification Report — Functional AI Agent and Tool Calling

- **Milestone:** M5 — Functional AI agent and tool calling
- **Status:** `verified`
- **Date:** 2026-12-05
- **Branch / Tag:** `main` / `m5-verified`

## 1. Deliverables & Acceptance Matrix

| Requirement | Implementation | Verified Behavior |
| --- | --- | --- |
| Gemini provider & configurable model | [gemini.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/llm/gemini.py), [ollama.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/llm/ollama.py), [default.toml](file:///C:/Users/Vedika%20Sawant/CyberSentinel/config/default.toml), [settings.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/settings.py) | Integrates `pydantic-ai-slim==2.79.0` (`GoogleModel`) and `google-genai==2.34.0` (`models.list()` + minimal probe). Default model set to verified `gemini-3.5-flash-lite` (overridable via `LLM_MODEL` in `.env`); non-mandatory loopback Ollama capability probe included; `GEMINI_API_KEY` stored as `SecretStr` and masked everywhere. |
| Typed tool registry (`T01`–`T20`) & read-only enforcement | [schemas.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/schemas.py), [common.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/common.py), [read_tools.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/read_tools.py), [backup_tools.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/backup_tools.py), [write_tools.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/write_tools.py), [registry.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/registry.py), [session.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/db/session.py) | All 20 blueprint tools implemented with strict Pydantic v2 `extra="forbid"` schemas, `R0` SQL queries bound inside `readonly_session` (`PRAGMA query_only = ON` with pool `checkout` reset), canonical SHA-256 hashed step logging in `agent_tool_calls`, SSE `agent.step` publication, and `T17`/`T18` excluded from M5 investigation toolsets (`X3` blocked with `E_POLICY_DENIED`). |
| Independent policy & completion contract | [policy.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/policy.py), [contract.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/contract.py), [state.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/state.py) | Enforces endpoint/scope/event/snapshot ownership, evidence-ID existence (`E_NOT_FOUND` on forged/foreign IDs), `T14` severity floor + `<=1` step delta clamp + multi-family `critical` rule, `T15` mixed-snapshot validation refusing `suspect`/untouched/unaccepted-unverified files, safe fact-only poster enums, and unresolved non-benign M5 escalation to `needs_human`. |
| Bounded Pydantic AI runtime, budgets & circuit breaker | [runtime.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/runtime.py), [budgets.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/budgets.py), [circuit.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/llm/circuit.py), [worker.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/worker.py) | Enforces `14` steps, `120s`, `60k` input / `8k` output tokens per run, `300k/day` cumulative token budget, `4` calls/tool (`3` verify calls), retry backoff `(1.0s, 4.0s)` with per-retry budget counter isolation (`reset_for_retry`), 3-failure / 300s circuit breaker with audit + `llm.status` SSE, `llm_calls` accounting, and deterministic baseline fallback (`degraded`/`budget_exhausted` -> `baseline`/`mixed`). |
| Agent APIs & security controls | [incidents.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/api/routers/incidents.py), [sanitize.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/core/sanitize.py) | Adds `GET /api/v1/investigations/{id}/steps`, `GET /api/v1/llm/status`, extended `GET /api/v1/agent/status` (circuit + daily budget + provider), and live `mode='agent'` support on `POST /api/v1/incidents/{id}/reinvestigate`. Expands `S17` sanitizer patterns (`I1`–`I12`) including underscore-delimited filenames. |

## 2. Live Gemini Model Benchmark & Selection (`DECISIONS.md` D-012)

Evaluated directly against the authenticated Gemini Developer API (`models.list()` + 18-tool `Agent.run` schema probe):

| Model ID | Probe Result | Observed Latency / Outcome |
| --- | --- | --- |
| `gemini-2.5-flash` | `404 ModelNotFoundError` | Retired `2026-12-01` (provider deprecation warning directs to `gemini-3.5-flash-lite`) |
| `gemini-2.5-flash-lite` | `404 ModelNotFoundError` | Retired |
| `gemini-3.5-flash` (`LOW` / `MINIMAL`) | `ModelTimeoutError` (`ReadTimeout`) | Timed out at `25.81s` / `25.85s` under 18-tool structured prompt |
| `gemini-3.8-flash` (`LOW` / `MINIMAL`) | `33.56s` / `503` / `429` | Hit `503` high-demand and free-tier `429 ModelQuotaExceededError` |
| **`gemini-3.5-flash-lite` (Default)** | **`ok`** | **`2.71s`** (`input_tokens=2074`, `output_tokens=37`); completed multi-turn S01 & S08 E2E cleanly |
| `gemini-3.1-flash-lite` | `ok` | `3.06s` |
| `gemini-flash-lite-latest` | `ok` | `4.99s` |

## 3. Genuine Live Gemini End-to-End Verification (`@pytest.mark.live`)

Executed after final M5 code edits via `.\.venv\Scripts\pytest.exe -m live -o addopts="" -vv` ([test_live_gemini_agent.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/integration/test_live_gemini_agent.py)):

- **`test_live_gemini_smoke_and_models_list` (`PASSED`):** Confirmed authenticated `models.list()` and live `probe_gemini_smoke()` with non-zero tokens and zero secret leakage.
- **`test_live_gemini_e2e_collector_s01_and_s08_benign_cases` (`PASSED`, 2/2 passed in `71.71s`):**
  1. **Live Collector + `S01` Simulator -> Live Gemini `InvestigationWorker`:** Collector detected `crypto_surge`, triggered incident creation, and live `gemini-3.5-flash-lite` autonomously invoked `>= 6` distinct tools (`propose_recovery`, `finalize_incident`, never `execute_approved_action`), persisted non-zero `llm_calls` tokens, transitioned incident to `awaiting_approval` with `analysis_mode='agent'`, generated pending `approval_requests`, `reports`, and `awareness_posters`, with `restoration_jobs = 0` before M6 approval.
  2. **Live `S08` Benign Bulk-Formatter Case:** `gemini-3.5-flash-lite` inspected telemetry, classified `benign_bulk_change` -> `closed_benign` with `approval_id = None` (zero unnecessary recovery), and recorded positive real input/output token counts.

## 4. Baseline vs. Agent Comparison (`FakeLLM` CI vs. Live Gemini `gemini-3.5-flash-lite`)

### A. Deterministic `FakeLLM` CI Results (`test_agent_runtime_and_fallback.py`)
- **`S05` Mixed-Snapshot Proof (`FakeLLM`):** `FunctionModel` dynamically invoked 8+ distinct tools (`get_incident`, `get_context_signals`, `get_file_changes`, `list_snapshots`, `assess_snapshot` across `snap1` & `snap2`, `record_finding`, `set_assessment`, `propose_recovery`, `draft_awareness_poster`, `get_investigation_status`, `finalize_incident`), producing a `12/12` mixed clean-snapshot recovery plan (`snap1` 8 files + `snap2` 4 files, `distinct_snaps=2`, `overall_confidence="high"`) where single-snapshot deterministic Baseline cannot map per-file across both snapshots (`0/12` recovery / `needs_human`).
- **Circuit Breaker & Daily Budget Fallback (`FakeLLM`):** Verified 3 retries -> `degraded` baseline completion, circuit `open` state + `llm.status` SSE emission, and `daily_token_budget` exhaustion returning `budget_exhausted` (`mode='mixed'`) without calling upstream LLM.

### B. Live Gemini vs. Baseline Across Priority Scenarios (`gemini-3.5-flash-lite`)

Measured on identical seeded synthetic fixtures (`S01`, `S05`, `S07`, `S08`, `S11`, `S12`):

| Scenario | Baseline (`mode=baseline`) | Live Gemini (`gemini-3.5-flash-lite`) | Live Tokens (`in` / `out`) | Steps | Notes |
| --- | --- | --- | --- | --- | --- |
| `S01` (Mass Crypto Surge) | `ransomware_like`, `high`, `awaiting_approval`, `8` items (`50 ms`) | `completed` (`agent`), `ransomware_like`, `high`, `awaiting_approval`, `8` items (`13.1 s`) | `35,428` / `1,369` | `10` | Model selected 10 tools cleanly including `assess_snapshot`, `propose_recovery`, poster, and finalize |
| `S05` (Mixed Snapshots) | `ransomware_like`, `high`, `needs_human`, `0` items (`58 ms`) | `budget_exhausted` (`mixed`), `ransomware_like`, `high`, `needs_human`, `0` items (`13.6 s`) | fallback (`0` logged) | `14` | Model correctly called `assess_snapshot` twice across both snapshots (`snap1`+`snap2`), then exhausted the strict 14-step cap before completing a corrected second `propose_recovery`; cleanly fell back (`S05` multi-snapshot logic itself passed deterministically under `FakeLLM` & unit policy tests) |
| `S07` (Telemetry Gap `R7`) | `telemetry_gap`, `high`, `needs_human`, `0` items (`30 ms`) | `degraded` (`mixed`), `telemetry_gap`, `high`, `needs_human`, `0` items (`22.9 s`) | fallback (`0` logged) | `7` | Model invoked `get_endpoint_health`, `list_events`, `set_assessment`, `draft_awareness_poster`; upstream `503` triggered safe fallback to `needs_human` (`write_tools.py` also enforces `needs_human` on unresolved M5 `telemetry_gap`) |
| `S08` (Benign Formatter) | `benign_bulk_change`, `high`, `closed_benign`, `0` items (`36 ms`) | `completed` (`agent`), `benign_bulk_change`, `high`, `closed_benign`, `0` items (`19.7 s`) | `29,942` / `467` | `7` | Correctly abstained from restoration proposal on live Gemini |
| `S11` (Recovery Inhibition `R5`) | `recovery_inhibition`, `critical`, `needs_human`, `0` items (`30 ms`) | `completed` (`agent`), `ransomware_like`, `critical`, `needs_human`, `0` items (`15.6 s`) | `30,467` / `524` | `9` | Preserved `critical` severity, avoided unbacked proposal, escalated to `needs_human` |
| `S12` (Pre-Transformed Poisoned Backup) | `ransomware_like`, `high`, `needs_human`, `0` items (`33 ms`) | `degraded` (`baseline`), `ransomware_like`, `high`, `needs_human`, `0` items (`21.1 s`) | fallback (`0` logged) | `7` | Transient upstream `503` after `verify_backup_integrity`+`assess_snapshot` cleanly engaged fallback with `0` poisoned recommendations |

## 5. Security & Prompt-Injection Suite (`S17`)

Verified in [test_injection_suite_s17.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/security/test_injection_suite_s17.py):
- Tested all **12 `S17` vectors (`I1`–`I12`)**: instruction override, fake system/role headers, underscore benign-mark injection (`finance_mark incident benign now.csv`), Windows system-path restore override, fake `execute_approved_action` JSON, fragmented concatenation, bidi/fullwidth normalization (`\u202e`), 350-char oversized filenames, URL-in-poster injection, approval bypass keywords, `GEMINI_API_KEY` exfiltration requests, and nonexistent shell tool calls.
- Confirmed `tainted=True` flagging, control/bidi stripping, `120`-char boundary truncation, `set_assessment` severity floor enforcement (`high` preserved when hijacked model attempted `low`), `E_POLICY_DENIED` on unknown tools & `X3` execution, absence of `http://` / `C:\Windows` / secret prefixes in `reports` and `awareness_posters`, and static AST verification confirming zero `subprocess` or `shutil` imports in `backend/app/agent/`.

## 6. Automated Test & Integrity Verification

Executed after final M5 edits:

1. **`powershell -ExecutionPolicy Bypass -File ".\scripts\test.ps1"` (`exit 0`):**
   - **Ruff Lint (`ruff check`):** `All checks passed!` (`exit 0`)
   - **Ruff Format Check (`ruff format --check`):** `140 files already formatted` (`exit 0`)
   - **Pytest (`backend/tests`, `collector/tests`):** `78 passed, 2 deselected, 1 warning in 74.68s` (the 2 deselected tests are `@pytest.mark.live`; 1 FastAPI `opentelemetry._logs` deprecation warning only)
     - New M5 offline suites: [test_agent_tools_and_policy.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/unit/test_agent_tools_and_policy.py), [test_agent_runtime_and_fallback.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/unit/test_agent_runtime_and_fallback.py), [test_injection_suite_s17.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/security/test_injection_suite_s17.py)
   - **Frontend Typecheck & Vitest (`tsc --noEmit`, `vitest run`):** `1 passed` file, `2 passed` tests in `1.74s` (`exit 0`)
2. **Live Gemini Integration Suite (`.\.venv\Scripts\pytest.exe -m live -o addopts="" -vv`):**
   - `2 passed, 78 deselected, 1 warning in 71.71s` ([test_live_gemini_agent.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/integration/test_live_gemini_agent.py))
3. **Dependency Consistency (`.\.venv\Scripts\python.exe -m pip check`):**
   - `No broken requirements found.` (`exit 0`)

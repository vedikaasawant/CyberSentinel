# M2_VERIFICATION.md — Milestone M2 Verification Record

**Milestone:** M2 — Endpoint collector and detection engine  
**Date:** 2026-12-05  
**Tag:** `m2-verified`  
**Commit message:** `M2: Endpoint collector and detection engine`

## 1. Acceptance Criteria Matrix (Blueprint Section 14 M2)

| Criterion | Verification Check | Result |
| --- | --- | --- |
| `SandboxFS` rejects traversal, reserved names, ADS, UNC, symlinks, junctions | `test_sandbox_fs.py` (29 parametrized + junction + static boundary checks) | Passed (30/30) |
| Synthetic generator produces 30 reproducible multi-format files | `test_make_sandbox_reproducible_and_valid_formats` + `demo-prep.ps1` | Passed (`.txt`, `.csv`, `.json`, `.docx`, `.xlsx`, `.pdf`, `.canary_*`) |
| Collector runs as separate OS process (`watchdog`, `psutil`, heartbeat) | `test_live_collector_subprocess_detects_s01_and_heartbeat_gap`, `measure_m2.py` | Passed |
| `S01` raises `R1`, `R2`, `R3` within 15 s of first modification | Live subprocess E2E (`test_collector_e2e.py` & `measure_m2.py`) | Passed (`5.20 s`) |
| `S08`–`S10` raise no detection above `low` (when `S08` paced <8/10s) | `test_rules_r5_r6_r7_r8_and_benign_suppression`, live `measure_m2.py` + `S08` 1.6s | Passed (`[]` detections) |
| Killing collector raises `R7` within `3 * interval + 1 s` | Live subprocess E2E (`interval=2s` -> `R7` at `6.75 s`) & unit clock check (`16 s > 15 s`) | Passed |
| Ingest HMAC auth (`401` empty body on bad sig) & replay idempotency | `test_ingest_hmac_auth_validation_and_replay_idempotency` | Passed |
| Collector spools & retries cleanly when API unavailable | `test_collector_sender_spool_and_recovery_when_api_down` | Passed |
| Baseline scanner hashes & handles locked/missing files gracefully | `test_baseline_endpoint_and_graceful_locked_file_skip` | Passed (30 scanned; 29+1 skipped on lock) |
| Simulator refuses non-sandbox, missing manifest, or `LAB_MODE=false` | `test_simulator_safety_guards_and_reversible_s01` | Passed (`hash_mismatches=[]` after `--undo`) |
| All M0/M1 regressions & frontend checks pass | `./scripts/test.ps1` | Passed |

## 2. Measured Detection Table (Live Separate Collector Subprocess)

Measured on `Python 3.12.10` / Windows 11 (`Win32NT 10.0.26200.0`) with `heartbeat_interval_s=2` (threshold `3 * 2 = 6 s`) against a seeded 30-file synthetic sandbox:

| Scenario | Description | Expected Rules | Measured Rules Fired | First Detection Latency | Full Expected Set Latency |
| --- | --- | --- | --- | --- | --- |
| `S01` | Reversible keystream transform + `.locked` rename (15 files, `0.05s` delay) | `R1, R2, R3` | `['R1', 'R2', 'R3']` | `5.20 s` | `5.20 s` |
| `S02` | Mass rename only (8 files, `0.05s` delay) | `R2` | `['R2']` | `2.09 s` | `2.09 s` |
| `S03` | In-place keystream entropy increase without rename (6 files) | `R3` | `['R3']` | `2.02 s` | `2.02 s` |
| `S06` | Benign `T1490` marker process + file activity | `R5, R1, R2` (+ `R3`) | `['R1', 'R2', 'R3', 'R5']` | `1.88 s` | `3.11 s` |
| `S07` | Collector subprocess terminated (`SIGTERM`) | `R7` | `['R7']` | `6.75 s` | `6.75 s` |
| `S08` (1.4s) | 20 text edits at `1.4s` interval (`8` edits in `9.8s < 10s` window) | `[]` or `R1` (honest window) | `['R1']` | `27.22 s` | — |
| `S08` (1.6s) | 20 low-entropy text edits paced at `1.6s` (`<8` per `10s`) | `[]` | `[]` | — | — |
| `S09` | Benign copy/create of 30 new `.txt` files | `[]` | `[]` | — | — |
| `S10` | Benign read-only drill | `[]` | `[]` | — | — |

## 3. Recorded Verification Outputs

### `./scripts/demo-prep.ps1` & `./scripts/reset-lab.ps1` (exit code 0)

```text
Generated 30 synthetic files in C:\CyberSentinelLab\sandbox (seed=42)
Demo sandbox prepared cleanly.
{"undone": true, "hash_mismatches": []}
Generated 30 synthetic files in C:\CyberSentinelLab\sandbox (seed=42)
Lab sandbox reset to clean seeded state.
```

### `./scripts/test.ps1` + `pip check` (executed after final code edits, exit code 0)

```text
=== 1. Ruff Lint ===
All checks passed!
=== 2. Ruff Format Check ===
92 files already formatted
=== 3. Pytest ===
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0
collected 56 items
backend\tests\integration\test_ingest_and_baseline.py ..                 [  3%]
backend\tests\integration\test_sse_and_api.py ...                        [  8%]
backend\tests\security\test_api_security.py ...                          [ 14%]
backend\tests\security\test_audit_chain.py .                             [ 16%]
backend\tests\security\test_sandbox_fs.py .............................. [ 69%]
backend\tests\security\test_simulator_safety.py ..                       [ 73%]
backend\tests\unit\test_core_utils.py .....                              [ 82%]
backend\tests\unit\test_db_schema.py ...                                 [ 87%]
backend\tests\unit\test_detection_rules.py ..                            [ 91%]
backend\tests\unit\test_gitignore.py .                                   [ 92%]
backend\tests\unit\test_health.py ..                                     [ 96%]
collector\tests\test_collector_e2e.py ..                                 [100%]
======================== 56 passed, 1 warning in 24.62s =========================
=== 4. Frontend Typecheck & Vitest ===
> tsc --noEmit
> vitest run
 ✓ tests/App.test.tsx (2 tests) 129ms
 Test Files  1 passed (1)
      Tests  2 passed (2)
All checks passed.
No broken requirements found.
```

### Unexecuted Checks (Deferred to Subsequent Milestones)

- Backup engine, verification tiers, selective restore, clean-point scorer (`M3`)
- Incident deduplication, baseline responder (`M4`)
- Agent tools `T01`–`T20` & `@live` LLM smoke tests (`M5`)
- Approval bypass suite `S16`, awareness studio `M7`, full UI `M8`, and 20-scenario harness `M9`

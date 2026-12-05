# M1_VERIFICATION.md — Milestone M1 Verification Record

**Milestone:** M1 — Database, backend and application foundation  
**Date:** 2026-12-05  
**Tag:** `m1-verified`  
**Commit message:** `M1: Database, backend and application foundation`

## 1. Runtime & Dependency Verification

- **`pip check`:** `No broken requirements found.`
- **Python (`.venv`):** `Python 3.12.10` (all dependencies pinned in `requirements.lock`)
- **Node.js Release Channel (`https://nodejs.org/dist/index.json`):**
  ```json
  {
    "version": "v26.14.0",
    "date": "2026-11-30",
    "lts": "Lithium",
    "security": false
  }
  ```
  Verified that `v26.14.0` is an official Node.js LTS (`"lts": "Lithium"`) release and passes frontend `tsc --noEmit`, `vite build`, and `vitest run`.

## 2. Acceptance Criteria Matrix (Blueprint Section 14 M1)

| Criterion | Verification Check | Result |
| --- | --- | --- |
| Fresh DB creates all tables with constraints | `test_fresh_db_creates_all_tables_wal_and_seed_data` | Passed (31 tables, WAL, FK=1) |
| Repeated migrations & seed are idempotent | `test_repeated_migrations_and_seed_are_idempotent` | Passed |
| CHECK & foreign key violations rejected; rollback works | `test_foreign_key_check_constraints_and_rollback` | Passed |
| Audit verify passes 1,000 entries & fails after edit | `test_audit_chain_1000_entries_and_tamper_detection` | Passed (`checked=1000`, bad id `500`) |
| `audit_logs` UPDATE & DELETE blocked by triggers | `test_audit_chain_1000_entries_and_tamper_detection` | Passed (`IntegrityError`) |
| Missing/invalid `X-CS-Token` returns `401` | `test_auth_matrix_requires_valid_token_and_origin` | Passed |
| Wrong/missing `Origin` on mutating route returns `403` | `test_auth_matrix_requires_valid_token_and_origin` | Passed |
| Non-loopback `Host` returns `403` | `test_non_loopback_host_header_rejected` | Passed |
| Mutating route rate limit (30/min) returns `429` | `test_mutating_rate_limit_enforced` | Passed |
| Secrets masked (`configured` + `last4`) & never leaked | `test_secret_masking_and_readonly_secret_protection` | Passed |
| Sanitization strips control/bidi chars, caps, flags markers | `test_sanitize_strips_control_bidi_caps_and_flags_injections` | Passed |
| SSE hub & `/api/v1/stream` deliver & replay events | `test_sse_hub_delivery_topic_filter_and_replay`, `test_http_stream_endpoint_replays_events` | Passed |
| Seed rules `R1`–`R8` & recipients idempotent | `test_fresh_db_creates_all_tables_wal_and_seed_data`, live `/api/v1/rules` | Passed (8 rules, 5 recipients) |
| Health reflects actual DB readiness | `test_health_endpoints_return_ok`, live `run.py` `/api/v1/health` | Passed (`db_ok=true`) |
| Frontend builds & Vitest passes | `./scripts/setup.ps1`, `./scripts/test.ps1` | Passed (`2 passed`) |

## 3. Recorded Verification Outputs

### `./scripts/test.ps1` + `pip check` (exit code 0)

```text
=== 1. Ruff Lint ===
All checks passed!
=== 2. Ruff Format Check ===
60 files already formatted
=== 3. Pytest ===
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0
collected 18 items
backend\tests\integration\test_sse_and_api.py ...                        [ 16%]
backend\tests\security\test_api_security.py ...                          [ 33%]
backend\tests\security\test_audit_chain.py .                             [ 38%]
backend\tests\unit\test_core_utils.py .....                              [ 66%]
backend\tests\unit\test_db_schema.py ...                                 [ 83%]
backend\tests\unit\test_gitignore.py .                                   [ 88%]
backend\tests\unit\test_health.py ..                                     [100%]
======================== 18 passed, 1 warning in 1.73s =========================
=== 4. Frontend Typecheck & Vitest ===
> tsc --noEmit
> vitest run
 ✓ tests/App.test.tsx (2 tests) 118ms
 Test Files  1 passed (1)
      Tests  2 passed (2)
All checks passed.
No broken requirements found.
```

### `./scripts/setup.ps1` & Live `run.py` Smoke Check (exit code 0)

```text
Applying SQLite migrations...
Database initialized at C:\Users\Vedika Sawant\CyberSentinel\data\cybersentinel.db | newly_applied=[1]
CyberSentinel setup completed successfully.
CyberSentinel check ok | host=127.0.0.1:8787 | data_dir=C:\Users\Vedika Sawant\CyberSentinel\data | db_exists=True | ui_built=True
/api/v1/health: {"status":"ok","version":"0.1.0","db_ok":true,"collector_status":"inactive","llm_status":"unconfigured"}
rules_count=8
audit_verify: {"ok":true,"checked":0,"first_bad_id":null,"reason":null,"tamper_model":"Hash-chained and SQL-trigger-protected (tamper-evident against SQL updates/deletes; not tamper-proof against direct filesystem modification of the SQLite file)."}
```

### Unexecuted Checks (Deferred to Subsequent Milestones)

- Collector process, `SandboxFS`, rules `R1`–`R8` evaluation, simulator (`M2`)
- Backup, verification tiers, restore (`M3`)
- Incident deduplication, baseline mode (`M4`)
- Agent tools `T01`–`T20` & `@live` LLM smoke tests (`M5`)
- Approvals & awareness (`M6`–`M7`), scenario suite (`M9`)

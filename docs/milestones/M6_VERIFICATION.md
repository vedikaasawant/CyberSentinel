# M6 Verification Report — Approval Workflow and Secure Action Execution

- **Milestone:** M6 — Approval workflow and secure action execution
- **Status:** `verified`
- **Date:** 2026-12-05
- **Branch / Tag:** `main` / `m6-verified`

## 1. Implemented Functionality & Deliverables

| Requirement | Implementation | Verified Behavior |
| --- | --- | --- |
| Approval lifecycle service | [service.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/approvals/service.py) | Implements `expire_stale_approvals` (30-min clock-check expiry), `list_approvals` (`status` / `kind` filters), `get_approval_detail` (DB-rendered plan, per-file verdicts/signals, uncertainties, escaped `rationale_untrusted`), `decide_approval` (enforces `409` non-pending/expired & `422` `plan_hash`/live-row mismatch, enqueues `resume_after_approval`), and rejection handling (up to `max_reproposals = 2`, then `needs_human`). |
| Approval & restoration REST APIs | [approvals.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/api/routers/approvals.py), [main.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/main.py) | Exposes `GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`, `POST /api/v1/approvals/{id}/decision` (never executes restore inline), and `GET /api/v1/restorations/{id}` with `X-CS-Token`, loopback `Origin`, strict `extra="forbid"` schemas, and ULID format checks. |
| Authorized execution boundary & `T17` | [write_tools.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/write_tools.py), [common.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/tools/common.py), [worker.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/worker.py), [restore.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/backup/restore.py) | `T17` (`execute_approved_action`) remains `E_POLICY_DENIED` inside `investigate`/`reinvestigate` and mismatched-ID contexts; unlocked only inside `resume_after_approval` for the exact approved `approval_id`. Pre-execution validation (`validate_approval_for_execution`) re-checks `approved` status, expiry, `canonical_sha256(plan)`, `recovery_recommendations.plan_hash`, live endpoint/scope/file/snapshot ownership, `assess_snapshot` (`suspect` refused), `SandboxFS` path/extension/reparse checks, and backup object SHA-256 before consuming the approval or preserving originals to `data/quarantine/<restoration_id>/`. Also supports `kind='publish_poster'` approval consumption. |
| Post-recovery verification & audit | [service.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/approvals/service.py) | Re-hashes every restored file against manifest `expected_sha256`, records `verified`/`failed`/`skipped`, transitions incident `awaiting_approval -> executing -> verifying -> resolved` (or `needs_human` on `partial`/`failed`), records concise recovery summary note (stating SHA-256 does not prove malware-freedom) and final `reports` row, and emits `approval.decided`, `restore.progress`, `restore.verified`, and `incident.updated` SSE events. |
| Canonical plan purity fix (`D-013`) & secret rotation | [baseline.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/baseline.py), [policy.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/app/agent/policy.py) | Kept `approval_requests.plan_json` strictly canonical (`{incident_id, sandbox_root, items}`) so `canonical_sha256(plan_json) == plan_hash` uniformly in baseline and agent modes. Rotated `CS_COLLECTOR_SECRET` in local `.env` (43-char random secret, never logged or committed). |

## 2. Security Controls & `S16` Bypass Suite Results

Verified in [test_approval_bypass_s16.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/security/test_approval_bypass_s16.py) (both tests `PASSED`, zero unintended sandbox hash changes):
- Rejects missing `approval_id`, `pending` approval execution, forged `plan_hash` (`422`), `expired` approval under controlled `+45m` clock (`409` decision / `RestoreAuthorizationError` execution), `rejected` approval (`409` / denied), `consumed` duplicate approval (`409` / denied), tampered `plan_json` escaping sandbox (`../../outside_escape.txt`), `suspect` snapshot candidate, `T17` calls during `investigate` or with mismatched `approval_id` (`E_POLICY_DENIED`), unauthenticated requests (`401`), and missing/wrong `Origin` (`403`).
- Verified two-thread concurrent execution race allows exactly **1** success (`ok:verified`) and rejects the duplicate attempt (`RestoreAuthorizationError`).
- Verified controlled partial mid-restore failure (`S14`, `simulate_fail_after_files=2`): originals preserved under `data/quarantine/<restoration_id>/`, `2 verified`, `1 failed`, `5 skipped`, job `status='partial'`, and incident escalated to `needs_human` (never `resolved`).

## 3. Complete End-to-End Recovery Results (Live Collector + Simulator + Gemini)

Executed end-to-end across a real sandbox, standalone `collector.main` process, `run_scenario("S01")`, live Gemini investigation (`gemini-3.5-flash-lite`), `POST /api/v1/approvals/{id}/decision` (`in_place`), and `resume_after_approval` restoration:

- **Offline CI E2E (`test_m6_e2e_collector_approval_restore_and_verify`):** `PASSED` (part of `81 passed` regression run).
- **Live Gemini M6 E2E (`test_live_gemini_m6_complete_e2e_demo`, `PASSED in 40.11s`):**
  - `analysis_mode`: `agent` (`tokens_in = 54588`, `tokens_out = 1954`)
  - `incident_status`: `resolved`
  - `restoration_id`: `01M92WXA7XS8Z5GJDBN1T40G1F`
  - `restored_count`: `15` (100% `actual_sha256 == expected_sha256`, originals preserved under `data/quarantine/`)
  - `rto_s`: `0.5009` s (approval-granted to verified restoration completion)
  - `data_loss_window_s`: `6.831` s (`first_suspicious_at` minus clean `snapshot.completed_at`)
  - `audit_checked`: `9` (all `GET /api/v1/audit/verify` hash-chain entries verified `ok: true`)

## 4. Verification Runs & Known Limitations

- **`powershell -ExecutionPolicy Bypass -File ".\scripts\test.ps1"` (`exit 0`):**
  - Ruff check: `All checks passed!` (`exit 0`)
  - Ruff format check: `144 files already formatted` (`exit 0`)
  - Pytest: **`81 passed, 3 deselected, 1 warning in 99.33s`** (the 3 deselected tests are `@pytest.mark.live`)
  - Frontend typecheck (`tsc --noEmit`) & Vitest (`vitest run`): `1` file, **`2 passed`** in `1.80s`
- **`.\.venv\Scripts\pytest.exe backend/tests/integration/test_m6_e2e_recovery.py -m live -k test_live_gemini_m6_complete_e2e_demo -o addopts="" -vv -s`:** **`1 passed, 1 deselected in 40.11s`** (`exit 0`)
- **`.\.venv\Scripts\python.exe -m pip check`:** `No broken requirements found.` (`exit 0`)

**Known Limitations:**
- SHA-256 post-restore verification confirms recovered files match the backed-up snapshot bytes identically; it does not prove a backed-up file was malware-free when captured.
- `publish_poster` approval execution cleanly transitions `awareness_posters.status` to `'published'`; full Awareness Studio templates, safety editor, distribution, and tracking UI remain scheduled for M7–M8.
- Windows unprivileged symlink creation raises `OSError` in non-Developer-Mode environments (handled gracefully in test; NTFS reparse/junction boundary enforcement remains covered by M2 `SandboxFS` tests).

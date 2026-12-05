# M4 Verification Report — Incident Management and Evidence Collection

- **Milestone:** M4 — Incident management and evidence collection
- **Status:** `verified`
- **Date:** 2026-12-05
- **Branch / Tag:** `main` / `m4-verified`

## 1. Deliverables & Acceptance Matrix

| Requirement | Implementation | Verified Behavior |
| --- | --- | --- |
| Incident correlation, dedupe & lifecycle | `backend/app/incidents/dedupe.py`, `severity.py`, `manager.py`, `backend/app/detect/engine.py` | Automatically correlates detections into open incidents inside caller TX using endpoint + scope + correlation-group + 5-min bucket + partial unique index `ux_inc_open_dedupe`. Prevents duplicate open incidents (including `S18` cross-bucket repeats and concurrent writers via `SAVEPOINT` + `IntegrityError`), escalates severity (`R4` -> `critical`, multi-family -> `critical`), and enforces `VALID_INCIDENT_TRANSITIONS`. |
| Evidence collection & provenance | `backend/app/incidents/evidence.py` | Persists canonical SHA-256 hashed evidence (`file_change`, `process`, `heartbeat_gap`, `backup_state`, `snapshot_assessment`, `context_signals`, `verification`, `finding`, `note`) with origin table, epistemic status (`observed` vs `inferred`), explicit uncertainties, sanitized `*_untrusted` strings, `tainted` flags, and strict process non-attribution (`temporal_correlation_only_no_kernel_pid_attribution`). |
| Affected-file identification | `backend/app/incidents/evidence.py` (`identify_affected_files`) | Reconciles rename/modify chains back to canonical baseline `file_id`, distinguishes `directly_affected` from `potentially_affected`, flags `telemetry_incomplete` / missing fields, and excludes untouched sandbox files. |
| Deterministic incident timeline | `backend/app/incidents/timeline.py` | Combines genuine persisted timestamps across telemetry, detections, incident creation, audit events, evidence rows, backup snapshots/verifications, jobs, recommendations, and approvals with deterministic `(ts, kind_priority, ref_id)` tie-breaking. |
| Persistent investigation queue & recovery | `backend/app/agent/queue.py`, `backend/app/agent/worker.py` | Transactional idempotent enqueueing (`inv:<incident>:<seq>`), concurrent duplicate prevention (`JobEnqueueConflictError`), atomic leasing (`lease_until = +150s`), bounded retries (`max_attempts = 3` -> `dead` + `needs_human`), and startup crash recovery (`recover_interrupted_jobs`). Initial `endpoint_activity` jobs wait 2 s (`run_after`) so multi-batch collector bursts aggregate before baseline triage runs. |
| Deterministic baseline investigator & report facts | `backend/app/agent/baseline.py`, `backend/app/reports/facts.py` | Zero-LLM workflow testing benign vs attack hypotheses, invoking existing `assess_snapshot` on `directly_affected` files only, selecting single clean snapshot (`T=pass`, zero `suspect`), generating `recovery_recommendations` + pending `approval_requests`, escalating missing/suspect/gap/fault cases to `needs_human`, closing benign bursts (`closed_benign`), and persisting `reports` (`facts_sha256`). |
| Incident & investigation REST + SSE API | `backend/app/api/routers/incidents.py`, `backend/app/main.py`, `backend/app/ingest/router.py` | Exposes list/detail/timeline/evidence/affected-files/recommendation/reinvestigate/close/investigations/reports/`agent/status` with `X-CS-Token`, loopback/Origin guards, strict Pydantic schemas, cursor pagination, SSE lifecycle publication, `422` rejection of `mode='agent'` prior to M5, and **no** unrestricted HTTP restore endpoint. |

## 2. Additional M3 Verification Review

1. **Why M3 `ASSESS_S3` Scored All 31 Files `suspect` When `S01` Transformed 15 Files:**
   - **Root cause verified in code (`sandbox_fs.py`, `lab/simulate.py`, `backup/scoring.py`):** The seeded sandbox contains `30` files (`lab/make_sandbox.py --seed 42`). Executing `S01` transforms and renames `15` targets (`.locked`), leaves `15` synthetic files untouched, and creates `1` simulator state file (`.sim_state.json`) included in `SandboxFS.walk_files()` (`30 + 1 = 31` files in Snapshot 2).
   - **Why all 31 scored `suspect`:** By Blueprint Section 8.7, signals `T` (Temporal cutoff), `H` (Monitoring health), and `D` (Delta sanity) are evaluated across the snapshot. Because Snapshot 2 completed after `first_suspicious_at`, `T = fail` (alongside `H = fail` and `D = fail`), and the deterministic Section 8.7 rule (`if t_state == "fail" or l_state == "fail" or other_fails >= 2: return "suspect"`) rightly marks every entry inside a temporally contaminated snapshot `suspect`.
   - **M4 separation verified:** We preserved `scoring.py` untouched and verified M4's `identify_affected_files` classifies only the **15** transformed/renamed files as `directly_affected` (plus `.sim_state.json` as `potentially_affected`), excluding the 15 untouched files from restoration plans.
2. **M3 `76.3 ms` Timing Clarification:**
   - `rto_s = 0.0763` (`restore.py`) measures exclusively **selective restoration execution time** from `approval_granted_at` through object re-hashing, quarantine preservation, atomic write, and post-restore SHA-256 verification of the 3 selected files — **not** complete end-to-end incident detection-to-recovery duration.

## 3. Live End-to-End M4 Demonstration (Zero Mocks)

Executed against live FastAPI/Uvicorn + `InvestigationWorker` + standalone `collector.main` subprocess on a seeded 30-file synthetic sandbox (`measure_m4.py`):

- **Sandbox Generation:** `gen_s=0.385`
- **Baseline + Snapshot 1 + Full Verify (`full_ok`):** `bkp_verify_s=2.051`
- **Detection Latency (`R1`, `R2`, `R3` after `S01`):** `det_latency_s=2.422`
- **End-to-End Baseline Investigation Complete (`awaiting_approval`):** `baseline_done_s=4.765`
- **Incident Correlation & Affected Set:** `incidents=1`, `rules=['R1', 'R2', 'R3']`, `severity=high`, `direct_affected=15`, `potential_affected=1` (`.sim_state.json`)
- **Recommendation, Timeline & Report:** `rec_items=15`, `rec_conf=high`, `timeline_len=50`, `report_sha=b54131a659e36a4e`

## 4. Deterministic Baseline Evaluation (`S01`–`S12`)

Measured across reproducible synthetic fixtures (`measure_m4.py`) as the M4 baseline evaluation benchmark:

| Scenario | Incidents | Detections Fired | Classification | Severity | Terminal / Next Status | Direct Affected | Clean Snapshot / Approval |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `S01` | `1` | `R1, R2, R3` | `ransomware_like` | `high` | `awaiting_approval` | `15` | `yes` / `yes` |
| `S02` | `1` | `R2` | `ransomware_like` | `high` | `awaiting_approval` | `8` | `yes` / `yes` |
| `S03` | `1` | `R3` | `ransomware_like` | `high` | `awaiting_approval` | `6` | `yes` / `yes` |
| `S04` | `0` | `[]` | `—` | `—` | `no_incident` (known slow-drip miss) | `0` | `no` / `no` |
| `S05` | `1` | `R1, R2, R3` | `ransomware_like` | `high` | `needs_human` (refuses per-file mix) | `15` | `no` / `no` |
| `S06` | `1` | `R1, R3, R5` | `recovery_inhibition` | `critical` | `awaiting_approval` | `9` | `yes` / `yes` |
| `S07` | `1` | `R7` | `telemetry_gap` | `high` | `needs_human` | `0` | `no` / `no` |
| `S08` | `1` | `R1` | `benign_bulk_change` | `high` | `closed_benign` | `8` | `no` / `no` |
| `S09` | `0` | `[]` | `—` | `—` | `no_incident` | `0` | `—` |
| `S10` | `0` | `[]` | `—` | `—` | `no_incident` | `0` | `—` |
| `S11` | `1` | `R6` | `backup_fault` | `medium` | `needs_human` | `0` | `no` / `no` |
| `S12` | `1` | `R1, R3` | `ransomware_like` | `high` | `needs_human` (`suspect` caught via `E`+`S`) | `8` | `no` / `no` |

## 5. Automated Test & Integrity Verification

Executed after final M4 edits (`powershell -ExecutionPolicy Bypass -File ".\scripts\test.ps1"` and `.\.venv\Scripts\python.exe -m pip check`):

- **Ruff Lint (`ruff check`):** `All checks passed!` (exit `0`)
- **Ruff Format Check (`ruff format --check`):** `118 files already formatted` (exit `0`)
- **Pytest (`backend/tests`, `collector/tests`):** `72 passed, 1 warning in 67.37s` (FastAPI `opentelemetry._logs` deprecation warning only)
  - New M4 suites: [test_incident_manager.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/unit/test_incident_manager.py), [test_evidence_and_timeline.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/unit/test_evidence_and_timeline.py), [test_investigation_queue_and_baseline.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/unit/test_investigation_queue_and_baseline.py), [test_incidents_api_and_e2e_demo.py](file:///C:/Users/Vedika%20Sawant/CyberSentinel/backend/tests/integration/test_incidents_api_and_e2e_demo.py)
- **Frontend Typecheck (`tsc --noEmit`) & Vitest (`vitest run`):** `1 passed` test file, `2 passed` tests in `1.88s` (exit `0`)
- **Dependency Consistency (`pip check`):** `No broken requirements found.` (`TEST_PS1_EXIT=0`, `PIP_CHECK_EXIT=0`)

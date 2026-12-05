# M3 Verification Report — Backup, Verification and Restoration Engine

- **Milestone:** M3 — Backup, verification and restoration engine
- **Status:** `verified`
- **Date:** 2026-12-05
- **Branch / Tag:** `main` / `m3-verified`

## 1. Deliverables & Acceptance Matrix

| Requirement | Implementation | Verified Behavior |
| --- | --- | --- |
| Content-addressed storage (`BackupEngine` / `BackupStore`) | `backend/app/backup/store.py`, `backend/app/backup/engine.py` | Content-addressed `objects/<2hex>/<sha256>`, `manifests/<id>.json`, `tmp/` atomic temp-write + `fsync` + `verify_open_handle_path` + `os.replace`; deduplication skips identical objects without silent overwrite (`BackupCorruptionError` if corrupt on disk). |
| Sandbox & repository boundary enforcement | `backend/app/backup/store.py`, `backend/app/backup/restore.py`, `backend/tests/security/test_sandbox_fs.py` | Source files read strictly through `SandboxFS`; repository and quarantine writes validated against canonical `data/backup_repo/` and `data/quarantine/` boundaries. |
| Deterministic manifests & structural validation | `backend/app/backup/manifest.py`, `backend/app/backup/structure.py` | Deterministic `build_snapshot_manifest`, `compute_manifest_bytes_sha256`, `list_snapshot_files`; format validators for `txt`, `md`, `json`, `csv`, `docx`, `xlsx`, `pdf`, `zip` (`other` -> `None`). |
| Scheduled & single-flight backups + crash recovery | `backend/app/backup/scheduler.py`, `backend/app/backup/engine.py` | `BackupScheduler` (`AsyncIOScheduler`) runs non-overlapping scheduled backups and sampled verifications; per-scope lock + DB running check raises `BackupConflictError` on overlap; `recover_interrupted_backups` sweeps `tmp/` orphans and marks interrupted jobs/snapshots cleanly (`S11`). |
| Three-tier integrity verification | `backend/app/backup/verify.py` | `verify_snapshot` implements `metadata`, `sampled`, and `full` (500 files / 200 MB ceiling) tiers, manifest hash checks, `R6` (`emit_r6_backup_event`) integration on failure (`S13`), and explicit `CHECKSUM_DISCLAIMER` & `METADATA_LIMIT_NOTE`. |
| Deterministic 7-signal clean-point scorer | `backend/app/backup/scoring.py` | `assess_snapshot` evaluates signals `T, L, S, E, X, H, D` per file, emits `compute_verdict` + `compute_recommendation_confidence` + `MANDATORY_UNCERTAINTIES`, and uses `TYPE_ENTROPY_BASELINES` fallback when initial baseline entropy exceeds `5.5` so pre-transformed `S12` files score `suspect`. |
| Selective restoration & quarantine preservation | `backend/app/backup/restore.py` | `build_canonical_restore_plan` and `execute_authorized_restore` enforce 7-point approval validation, atomic `consumed` transition, disk space check (`shutil.disk_usage`), pre-restore preservation in `data/quarantine/<restoration_id>/`, `in_place` & `side_by_side` modes, post-restore SHA-256 verification, `S14` `partial` recovery, and measured `rto_s` / `data_loss_window_s`. |
| Backup API & security posture | `backend/app/api/routers/backups.py`, `backend/app/deps.py`, `backend/app/main.py` | Exposes snapshot list/detail/files, manual backup trigger, job status, verify trigger, and schedule `GET`/`PUT`; deliberately exposes **no** unrestricted HTTP restore endpoint (approval-gated until M6). |

## 2. Measured Dataset & Synthetic Recovery Results

Measured against the seeded 30-file synthetic sandbox (`lab/make_sandbox.py --seed 42`) and controlled attack + recovery flow (`measure_m3.py` + `backend/tests/integration/test_m3_restore_and_e2e_demo.py`):

- **Initial Backup (`SNAP1`):** `files=30 bytes=168371 new=30 dedup=0 dur_s=0.719`
- **Deduplicated Repeat Backup (`SNAP2`):** `files=30 bytes=168371 new=0 dedup=30 dur_s=0.5`
- **Three-Tier Verification (`VERIFY`):** `meta_ms=63(ok) sampled_ms=47(ok) full_ms=109(ok)`
- **Clean-Point Scoring Pre-Attack (`ASSESS_S1`):** `{'verified_structural': 30, 'likely_clean': 0, 'unverified': 0, 'suspect': 0}`
- **Clean-Point Scoring During Active `S01` (`ASSESS_S3`):** `{'verified_structural': 0, 'likely_clean': 0, 'unverified': 0, 'suspect': 31}` *(Snapshot 2 contained 30 synthetic files + 1 `.sim_state.json`; all 31 scored `suspect` due to valid snapshot-wide `T=fail` per Section 8.7, not because all 31 were directly altered — verified in M4)*
- **Authorized Selective Restoration (`RESTORE`):** `status=verified files=3 rto_s=0.0763 data_loss_window_s=11.232` *(measured selective restoration execution time from `approval_granted_at` to post-restore hash verification, not full end-to-end incident recovery duration)*

## 3. Automated Test & Integrity Verification

Executed after final M3 formatting edits (`powershell -ExecutionPolicy Bypass -File ".\scripts\test.ps1"` and `.\.venv\Scripts\python.exe -m pip check`):

- **Ruff Lint (`ruff check`):** `All checks passed!` (exit `0`)
- **Ruff Format Check (`ruff format --check`):** `104 files already formatted` (exit `0`)
- **Pytest (`backend/tests`, `collector/tests`):** `63 passed, 1 warning in 52.11s` (FastAPI `opentelemetry._logs` deprecation warning only)
  - Includes unit tests (`test_backup_and_verify.py`, `test_clean_point_scorer.py`), integration tests (`test_m3_restore_and_e2e_demo.py`), security tests (`test_sandbox_fs.py`, `test_api_security.py`, `test_audit_chain.py`, `test_simulator_safety.py`), and collector E2E tests (`test_collector_e2e.py`).
- **Frontend Typecheck (`tsc --noEmit`) & Vitest (`vitest run`):** `1 passed` test file, `2 passed` tests in `1.69s` (exit `0`)
- **Dependency Consistency (`pip check`):** `No broken requirements found.` (`PIP_CHECK_EXIT=0`, `TEST_PS1_EXIT=0`)

## 4. Security Architecture & Honest Limitations

- **Non-Immutability:** The local backup store (`data/backup_repo/`) is write-once by application convention and tamper-evident via SHA-256 content addressing and manifest/audit verification, **not** immutable or ransomware-proof against local administrators or malware running under the same OS user.
- **Checksums vs. Cleanliness:** SHA-256 verification confirms stored objects match the bytes captured at backup time (`CHECKSUM_DISCLAIMER`); files already encrypted/corrupted before capture (`S12`) match their snapshot hash yet fail structural (`S`) and entropy (`E`) checks and are classified `suspect`.
- **Restore Gate:** No open HTTP restore route is registered in M3; restoration requires validated pre-authorized execution (`S16` enforcement will connect to UI/API approval workflows in M6).
- **Retained M2 Calibration Note (`S08`):** Modifying 20 low-entropy text files at `1.4s` intervals spans `9.8s` per 8 files and triggers `R1`, whereas `1.6s` spacing produces `[]` detections; M4/M5 investigation triage handles benign bulk classification.

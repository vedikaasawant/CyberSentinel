# M0_VERIFICATION.md — Milestone M0 Verification Record

**Milestone:** M0 — Repository and environment setup  
**Date:** 2026-12-05  
**Tag:** `m0-verified`  
**Commit message:** `M0: Repository and environment setup`

## 1. Environment Details

- **OS:** Microsoft Windows (`Win32NT 10.0.26200.0`, PowerShell `5.1.26100.9818`)
- **Python (Project `.venv`):** `Python 3.12.10` (64-bit, installed user-locally at `%LocalAppData%\Programs\Python\Python312`; existing `Python 3.10.11` preserved)
- **Node.js / npm:** `Node.js v26.14.0` LTS / `npm 11.21.3` (installed user-locally at `%LocalAppData%\Programs\nodejs` via official SHA-256 verified zip)
- **Git:** `git version 2.54.0.windows.1`
- **Controlled Sandbox Boundary:** `C:\CyberSentinelLab\sandbox\.cybersentinel_sandbox`
- **Gitignored Runtime Data Directory:** `C:\Users\Vedika Sawant\CyberSentinel\data\` (`backup_repo/`, `quarantine/`, `logs/`, `.api_token`)

## 2. Acceptance Criteria Matrix

| Criterion (Blueprint Section 14 M0) | Verification Check | Result |
| --- | --- | --- |
| `setup.ps1` succeeds on Windows profile | `powershell -ExecutionPolicy Bypass -File ".\scripts\setup.ps1"` | Passed (exit 0) |
| `python run.py` serves built UI and `/health` | Started `run.py`, queried `/health`, `/api/v1/health`, and `/` | Passed (`status=ok`, HTTP 200 UI) |
| `pytest` and `vitest` each run at least one passing test | `./scripts/test.ps1` | Passed (`3 passed` pytest, `1 passed` vitest) |
| `ruff` lint/format and `tsc --noEmit` pass | `./scripts/test.ps1` | Passed (0 lint errors, 34 files formatted, typecheck exit 0) |
| `git status` shows `.env` untracked and ignored | `git status --ignored -s` | Passed (`!! .env`, `!! data/`, `!! .venv/`) |
| Pre-commit secret scanner configured and passing | `.venv\Scripts\pre-commit.exe run --all-files` | Passed (`Detect secrets` & `Forbid committing .env`) |
| Compatibility decisions recorded | `docs/DECISIONS.md` (`D-001`–`D-006`) | Passed |
| Dependency lock files exist | `requirements.lock` and `frontend/package-lock.json` | Passed |

## 3. Recorded Verification Outputs

### `./scripts/setup.ps1` (exit code 0)

```text
Using Python: Python 3.12.10
Using Node.js: v26.14.0 | npm: 11.21.3
...
Built frontend bundle:
dist/index.html 0.44 kB
dist/assets/index-BtAQA2PD.css 21.42 kB
dist/assets/index-Ci-zvyB4.js 228.70 kB
✓ built in 1.39s
Skipping DB migrations (not yet implemented in M0).
CyberSentinel setup completed successfully.
```

### `./scripts/test.ps1` (exit code 0)

```text
=== 1. Ruff Lint ===
All checks passed!
=== 2. Ruff Format Check ===
34 files already formatted
=== 3. Pytest ===
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0
collected 3 items
backend\tests\unit\test_gitignore.py .                                   [ 33%]
backend\tests\unit\test_health.py ..                                     [100%]
======================== 3 passed, 1 warning in 0.11s =========================
=== 4. Frontend Typecheck & Vitest ===
> tsc --noEmit
> vitest run
 ✓ tests/App.test.tsx (1 test) 103ms
 Test Files  1 passed (1)
      Tests  1 passed (1)
All checks passed.
```

### Live `run.py` Smoke Check (exit code 0)

```text
CyberSentinel check ok | host=127.0.0.1:8787 | data_dir=C:\Users\Vedika Sawant\CyberSentinel\data | ui_built=True
/health: {"status":"ok","version":"0.1.0","db_ok":false,"collector_status":"inactive","llm_status":"unconfigured"}
/api/v1/health: {"status":"ok","version":"0.1.0","db_ok":false,"collector_status":"inactive","llm_status":"unconfigured"}
UI status=200 has_title=True
```

### Pre-commit Secret Scan (exit code 0)

```text
Detect secrets...........................................................Passed
Forbid committing .env or runtime data files.............................Passed
```

### Unexecuted Checks in M0 (Out of Scope Until Later Milestones)

- Database schema migration & audit chain tests (`M1`)
- Collector telemetry, `SandboxFS`, detection rules `R1`–`R8` (`M2`)
- Backup, verification, restoration (`M3`)
- Incident management & baseline responder (`M4`)
- Agent tool calling & `@live` LLM tests (`M5`)
- Approval enforcement & awareness (`M6`–`M7`)
- Scenario evaluation harness (`M9`)

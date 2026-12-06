# Milestone M10 Verification Report — Demo Preparation and Documentation

- **Milestone:** `M10`
- **Status:** `verified`
- **Date:** 2026-12-06

## 1. Delivered Presentation & Operational Artifacts

1. **Windows Launch & Shutdown Scripts:**
   - [start_demo.ps1](file:///C:/Users/Vedika%20Sawant/CyberSentinel/start_demo.ps1) — Validates `.venv` and `frontend/dist/`, ensures seeded sandbox via `scripts/demo-prep.ps1`, runs `run.py --check-only`, launches FastAPI (`127.0.0.1:8787`) and `collector.main` as hidden background processes tracked strictly in `data/demo_pids.json`, polls `/api/v1/health`, and launches browser with `#token=` fragment auth without printing secrets.
   - [stop_demo.ps1](file:///C:/Users/Vedika%20Sawant/CyberSentinel/stop_demo.ps1) — Stops only the tracked CyberSentinel `collector_pid` and `api_pid` recorded in `data/demo_pids.json` and removes the PID file cleanly.
   - [scripts/reset-lab.ps1](file:///C:/Users/Vedika%20Sawant/CyberSentinel/scripts/reset-lab.ps1) — Restores the clean seeded synthetic sandbox (`C:/CyberSentinelLab/sandbox`) exclusively.
2. **Presentation & Defense Documentation:**
   - [DEMO_GUIDE.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/DEMO_GUIDE.md) — 5–7 minute step-by-step live walkthrough spanning all 4 pillars (*Detect, Investigate, Educate, Recover*).
   - [VIVA_GUIDE.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/VIVA_GUIDE.md) — Technical Q&A covering `SandboxFS`, `S17` prompt injection defenses, baseline fallback resilience, clean-point scoring, tamper-evident honesty, and process correlation limits.
   - [README.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/README.md), [ARCHITECTURE.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/ARCHITECTURE.md), [AGENTS.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/AGENTS.md), and [IMPLEMENTATION_PLAN.md](file:///C:/Users/Vedika%20Sawant/CyberSentinel/IMPLEMENTATION_PLAN.md) updated cleanly to reflect completed milestones `M0`–`M10`.

## 2. Final Verification Results

- **Demo Startup & Shutdown Smoke Test:**
  - `.\start_demo.ps1 -NoBrowser` -> `HEALTH_OK=ok DB=True LLM=configured` (exit code 0)
  - `.\stop_demo.ps1` -> stopped tracked PIDs cleanly (exit code 0)
  - `.venv\Scripts\python.exe run.py --check-only` -> `db_exists=True | ui_built=True` (exit code 0)
- **Full Regression Suite (`.\scripts\test.ps1` + `pip check`):**
  - `ruff check backend collector lab eval run.py`: **All checks passed! (exit code 0)**
  - `ruff format --check`: **152 files already formatted (exit code 0)**
  - `pytest -m "not live"`: **85 passed, 4 deselected in 101.38s (exit code 0)**
  - `frontend npm run typecheck`: **Passed (exit code 0)**
  - `frontend npm test` (`vitest run`): **2 passed in 724ms (exit code 0)**
  - `pip check`: **No broken requirements found. (exit code 0)**
- **Previously Verified Live M9 Gemini Run (`test_live_gemini_m9_four_pillar_e2e_demo`):** **PASSED in 39.53s** (`0ad38f2`, prior to documentation-only M10 edits).

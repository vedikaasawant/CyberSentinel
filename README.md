# CyberSentinel — Agentic Cyber Resilience Platform

**Tagline:** *Detect. Investigate. Educate. Recover.*

CyberSentinel is a local-first, single-endpoint educational cyber resilience platform unifying user-mode endpoint monitoring, an autonomous bounded Gemini AI investigator, SHA-256 content-addressed backup & recovery with human approval gates, and incident-driven cybersecurity awareness posters through one correlated workflow.

> **Safety Notice:** CyberSentinel runs exclusively on authorized local machines against synthetic demonstration data inside `C:/CyberSentinelLab/sandbox` (`SandboxFS`-enforced). Its lab simulator (`LAB_MODE=true`) performs benign, reversible byte transformations confined strictly to that synthetic sandbox.

---

## Core Capabilities (4 Pillars)

1. **Detect (Endpoint Telemetry & Rules Engine):** Separate user-mode `watchdog` + `psutil` + heartbeat collector sending HMAC-SHA256 signed sequence-numbered telemetry batches to FastAPI, evaluated by deterministic rules `R1`–`R8` with open-incident deduplication.
2. **Investigate (Bounded Gemini AI + Deterministic Baseline Fallback):** Pydantic AI investigator (`gemini-2.5-flash` / configurable model) with 20 strictly typed tool contracts (`T01`–`T20`), `PRAGMA query_only = ON` SQL reads, step/time/token circuit breakers, `S17` prompt-injection containment, and automatic deterministic baseline fallback.
3. **Recover (Content-Addressed Backups & Approval-Gated Restoration):** Write-once SHA-256 blob repository, 7-signal clean-point scoring (`T, L, S, E, X, H, D`), canonical `plan_hash` human approval gate, pre-restore quarantine preservation (`./data/quarantine/`), and post-restore per-file SHA-256 verification.
4. **Educate (Awareness Studio):** Incident-grounded security awareness poster generator (Gemini AI + deterministic fallback), strict safety filter rejecting URLs/paths/emails/secrets, human publish approval, SVG & print-ready HTML/PDF export, and simulated local staff inbox tracking.

---

## What CyberSentinel Is — and Is Not

| Capability | Status & Honest Boundary |
| --- | --- |
| File, process, and heartbeat telemetry | Implemented: user-mode polling (1s) and `watchdog` file events; polling can miss brief processes |
| Writing-process attribution | **Heuristic temporal correlation only** (`no kernel minifilter PID attribution`), stated explicitly in UI and reports |
| Backup repository & audit log | **Tamper-evident by SHA-256 chaining** (write-once by convention), **not OS-immutable or ransomware-proof** |
| Collector tamper protection | Privileged attackers can stop the collector; CyberSentinel detects heartbeat silence via `R7` |
| Staff distribution | Local simulated classroom/lab recipients (`distribution_mode: local_simulated`), no external email server |

---

## Quick Start (Windows Presentation Mode)

1. Ensure Python 3.12+, Node.js LTS, and Git are installed, and `.env` is configured from `.env.example` with `GEMINI_API_KEY` and `LAB_MODE=true`.
2. Initial one-time setup (if not already initialized):
   ```powershell
   .\scripts\setup.ps1
   .\scripts\demo-prep.ps1
   ```
3. **Launch full platform and open web UI cleanly:**
   ```powershell
   .\start_demo.ps1
   ```
   (Follow [DEMO_GUIDE.md](DEMO_GUIDE.md) for the 5–7 minute 4-pillar walkthrough, and [VIVA_GUIDE.md](VIVA_GUIDE.md) for defense Q&A.)
4. **Stop demo cleanly or reset sandbox:**
   ```powershell
   .\stop_demo.ps1
   .\scripts\reset-lab.ps1
   ```

---

## Verification & Documentation

- Run all checks (Ruff lint/format, Pytest offline suite, TypeScript typecheck, Vitest):
  ```powershell
  .\scripts\test.ps1
  ```
- Architecture & state machines: [ARCHITECTURE.md](ARCHITECTURE.md)
- Security model & test evidence: [SECURITY.md](SECURITY.md)
- Milestone tracker (`M0`–`M10`): [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)
- Architectural decisions: [docs/DECISIONS.md](docs/DECISIONS.md)
- Approved technical blueprint: [docs/BLUEPRINT.md](docs/BLUEPRINT.md)

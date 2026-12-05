# CyberSentinel — Agentic Cyber Resilience Platform

CyberSentinel is a local-first, single-endpoint educational cyber resilience platform that connects user-mode endpoint monitoring, an autonomous bounded AI investigator, verifiable snapshot backup/recovery, and incident-bound cybersecurity awareness posters through one correlated incident record.

> **Safety Notice:** CyberSentinel is built exclusively for authorized local machines using **synthetic data only** inside an isolated sandbox directory (`C:/CyberSentinelLab/sandbox`). Its threat simulator performs benign, reversible byte transformations confined to that synthetic sandbox.

## What CyberSentinel Is — and Is Not

| Capability | Status |
| --- | --- |
| File, process, and heartbeat telemetry (this laptop) | Implemented (M2+): user-mode polling and file events; polling can miss very short-lived processes; file events do not name the writing process |
| Writing-process attribution | Heuristic only (time correlation and per-process open-file checks); stated explicitly in reports |
| Rule-based detection, severity, incidents, evidence | Deterministic rules (`R1`–`R8`) with severity floors and deduplication |
| Backup, hash manifests, tiered verification, selective restore | Content-addressed object store with pre-restore preservation on synthetic data |
| Clean-point scoring | Deterministic 7-signal evidence ladder (`T, L, S, E, X, H, D`); cannot prove absence of semantic tampering |
| Ransomware-like activity & T1490 simulation | Benign, reversible, sandbox-confined emulator and marker command line |
| Backup repository protection | **Not immutable and not ransomware-proof.** Locally writable directory; append-only by convention and tamper-evident by hash chaining |
| Collector tamper resistance | Not provided; a privileged attacker can stop it, and CyberSentinel detects the resulting heartbeat silence |
| Kernel-level sensor, ML detection, fleet management | Not provided (out of scope for a single-endpoint educational build) |

## Architecture Overview

```
Collector Process (watchdog, psutil, heartbeat)
   │  signed HMAC batches + sequence numbers
   ▼
FastAPI + Workers Process (127.0.0.1:8787)
   ├── Ingest ─▶ SQLite (WAL) ─▶ Deterministic Detector (R1–R8) ─▶ Incident Manager
   ├── Agent Job Queue ─▶ Bounded Investigator Agent (20 typed tools + Policy Engine)
   ├── Backup & Restore Engine (content-addressed store + SandboxFS + Approval Gate)
   ├── Awareness Studio (incident-fact posters + safety scanner + inbox tracking)
   └── Hash-Chained Audit Log + REST / SSE ─▶ React + TypeScript Console
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete architecture, state machines, tool registry, and schema design, and [docs/BLUEPRINT.md](docs/BLUEPRINT.md) for the full specification.

## Quick Start (Windows)

1. Ensure Python 3.12+, Node.js LTS, and Git are installed.
2. Clone or open this repository in a short path (do not place `CS_SANDBOX_ROOT` inside OneDrive or `Documents`).
3. Copy `.env.example` to `.env` and add your Gemini API key (`GEMINI_API_KEY`) to `.env` only (never commit `.env`).
4. Initialize environments and database:
   ```powershell
   ./scripts/setup.ps1
   ```
5. Prepare synthetic sandbox data (available from M2+):
   ```powershell
   ./scripts/demo-prep.ps1
   ```
6. Start the platform:
   ```powershell
   python run.py
   ```
   Open `http://127.0.0.1:8787`.

## Testing & Evaluation

- Run linting, backend tests, and frontend tests:
  ```powershell
  ./scripts/test.ps1
  ```
- Run the reproducible scenario evaluation harness (available from M9):
  ```powershell
  python eval/run_scenarios.py --mode baseline
  python eval/run_scenarios.py --mode agent
  ```
  Evaluation outputs are written to `eval/results/<date>/`.

## Known Limitations & Documentation

- Security model, trust boundaries, and residual risks: [SECURITY.md](SECURITY.md)
- Milestone tracker and scope cuts: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)
- Architecture & blueprint deviation log: [docs/DECISIONS.md](docs/DECISIONS.md)
- Full approved blueprint: [docs/BLUEPRINT.md](docs/BLUEPRINT.md)

## License & Credits

Academic / educational capstone project — CyberSentinel. Built with FastAPI, Pydantic AI, SQLite, React, Vite, Tailwind CSS, and Vitest.

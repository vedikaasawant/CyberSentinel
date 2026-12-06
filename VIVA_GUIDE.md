# CyberSentinel — Viva & Technical Defense Guide

Concise, honest answers to likely internship evaluation and viva questions grounded directly in the implemented CyberSentinel codebase.

---

## Q1: How does CyberSentinel prevent the AI agent from causing damage or deleting real files?
- **No raw path or shell tools:** None of the 20 agent tools (`T01`–`T20`) accept filesystem paths, shell commands, or hostnames. The agent operates strictly on internal database ULIDs (`incident_id`, `snapshot_id`, `file_id`).
- **Execution boundary (`X3`):** The AI agent only *proposes* a recovery plan (`P2` permission class). Restores run only after a human submits an explicit approval decision containing the matching 64-hex SHA-256 `plan_hash`, which is atomically checked (`pending/approved` -> `consumed`), recomputed against live database records, and executed by `execute_authorized_restore` inside `SandboxFS`.
- **Mandatory `SandboxFS`:** All sandbox file operations require the `.cybersentinel_sandbox` sentinel file, reject path traversal (`..`), UNC/drive/ADS syntax, Windows reserved device names, files > 10 MB, symlinks, NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), and verify the final open file handle path (`GetFinalPathNameByHandle`).

## Q2: What happens if an attacker embeds prompt injections in a file name or ransom note?
- Telemetry strings, filenames, process command lines, and LLM rationale are sanitized at ingestion and persistence (`strip_control_and_bidi`, length capping, marker detection) and carried explicitly in `*_untrusted` / `tainted` fields.
- Read-only SQL tools enforce `PRAGMA query_only = ON`.
- Model prose has **no text-to-action execution path** (`FakeLLM` / `S17` `I1`–`I12` suite tests verify hijacked outputs cannot invoke nonexistent tools, cannot bypass approval, cannot downgrade severity floors, and cannot inject phishing URLs or local paths into Awareness Posters).

## Q3: What happens if Gemini API quota runs out, internet is offline, or the LLM fails during the demo?
- CyberSentinel degrades gracefully rather than halting. After consecutive LLM failures, the circuit breaker opens and the investigation worker seamlessly runs the **deterministic baseline investigator** (`backend/app/agent/baseline.py`), which calls the same underlying clean-point scorer, evidence builder, recommendation creator, and factual report generator with `analysis_mode = "baseline"` (or `"mixed"`).
- Similarly, Awareness Studio (`POST /api/v1/posters/generate`) automatically falls back to deterministic incident-grounded templates when Gemini is disabled or unavailable.

## Q4: How do you decide which backup snapshot is safe to restore from?
- `backend/app/backup/scoring.py` computes a deterministic 7-signal rubric (`T` Temporal margin before `first_suspicious_at`, `L` Lineage vs pre-incident baseline, `S` Structural format integrity for `.txt/.csv/.json/.pdf/.docx/.xlsx`, `E` Entropy delta vs file type baseline, `X` Name/extension consistency, `H` Collector heartbeat health during the backup window, `D` Delta sanity across snapshot).
- Verdicts (`verified_structural`, `likely_clean`, `unverified`, `suspect`) are rendered straight from database evidence rows to the human Approval UI alongside ordinal confidence (`low`/`medium`/`high`).

## Q5: Is your audit log or local backup repository completely tamper-proof?
- **No — we state this honestly.** Both SQLite (`data/cybersentinel.db`) and `data/backup_repo/` sit on the local user-writable filesystem. A privileged attacker or malware running under the same Windows user account could modify them directly.
- CyberSentinel provides **tamper-evident** security:
  1. `audit_logs` maintains a sequential SHA-256 hash chain (`entry_hash = SHA256(prev_hash + canonical JSON)`) plus SQLite `BEFORE UPDATE/DELETE` abort triggers, allowing `GET /api/v1/audit/verify` to detect tampering.
  2. Snapshots compute SHA-256 content-addressed blob digests and manifest chains (`metadata`, `sampled`, `full` verification) and never overwrite existing objects.

## Q6: Can the endpoint collector tell with 100% certainty *which process* encrypted a file?
- **No.** On user-mode Windows (`watchdog` + 1-second `psutil` polling without a kernel minifilter driver), file events do not identify the writing PID and ultra-short-lived processes can exit between polls.
- CyberSentinel reports process associations strictly as **temporal correlations** (labeled explicitly in both API payloads, `Endpoints -> Processes`, and reports: `temporal_correlation_only_no_kernel_pid_attribution`), never claiming kernel-level attribution.

## Q7: What safety measures protect the Awareness Poster feature from misuse or phishing?
- `backend/app/awareness/safety.py` scans both AI-generated and human-edited poster content to reject external URLs, file system paths, email addresses, secret tokens, and injection markers (`422 E_SAFETY_REJECTED`).
- Every poster is strictly bound to a real recorded incident (`incident_id`), requires an explicit `publish_poster` human approval decision before publication, and delivers strictly inside a **`local_simulated` classroom inbox** (never sending real outbound emails or SMS).

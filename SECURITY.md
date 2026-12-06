# SECURITY.md — CyberSentinel Security Model & Controls

This document defines the threat model, trust boundaries, implemented controls, and honest residual limitations of CyberSentinel as specified in [docs/BLUEPRINT.md](docs/BLUEPRINT.md) Section 13.

## 1. Threat Model & Trust Boundaries

- **Protected Assets**:
  - Synthetic files inside `CS_SANDBOX_ROOT` (`C:/CyberSentinelLab/sandbox`).
  - Content-addressed backup repository and manifests (`./data/backup_repo/`).
  - SQLite database, audit chain, API token (`./data/.api_token`), and LLM API key (`.env`).
- **Actors & Trust Levels**:
  - **Local Operator (Human)**: Trusted at approval UI; all state-changing actions require explicit confirmation and valid `plan_hash`.
  - **Endpoint Telemetry & File/Process Names**: **Untrusted.** Treated as potentially adversarial input (prompt injection / path spoofing).
  - **LLM Output & Model Rationale**: **Untrusted.** Validated by Pydantic schemas, constrained by the independent policy engine, and displayed escaped in `UntrustedText` blocks.
  - **Collector Process**: Authenticates event batches via HMAC-SHA256 (`CS_COLLECTOR_SECRET`) and monotonic sequence numbers.

## 2. Security Controls Matrix

| Control Area | Requirement / Mechanism | Planned Module / Code Location | Verification Suite |
| --- | --- | --- | --- |
| Filesystem Sandboxing | `SandboxFS` enforces sentinel `.cybersentinel_sandbox`, relative paths only, rejects traversal (`..`), UNC, ADS, reserved device names, >10 MB | `backend/app/sandbox/` (M2) | Adversarial path suite (M2) |
| Windows Reparse Points | `os.lstat` checks `FILE_ATTRIBUTE_REPARSE_POINT` on every path segment + `GetFinalPathNameByHandle` check after open | `backend/app/sandbox/reparse.py` (M2) | Junction-swap test (M2) |
| Local API Access Controls | Loopback bind (`127.0.0.1`), `Host`/`Origin` validation, `X-CS-Token`, rate limits (30/min mutating), no prod CORS | `backend/app/main.py`, `deps.py` (M1+) | Auth matrix test (M1) |
| Approval Validation | 7-point execution guard: `approved`, unexpired, recomputed `plan_hash`, source re-hash, target check, atomic `consumed` update | `backend/app/approvals/service.py`, `agent/policy.py` (M5–M6) | `S16` bypass suite (M6) |
| Restricted Agent Tools | Only 20 typed tools (`T01`–`T20`); IDs only (no paths/commands); no `subprocess`, `os.system`, or `shutil.rmtree` in agent code | `backend/app/agent/tools/` (M5) | Static import & policy tests (M5) |
| Backup Integrity | Atomic temp-write + `fsync` + `os.replace`; manifest SHA-256 chain; `metadata`, `sampled`, `full` verification tiers | `backend/app/backup/` (M3) | `S11`, `S13` crash/corrupt tests (M3) |
| Safe Restoration | Pre-restore copy to `data/quarantine/<restoration_id>/` (never deleted), temp-write + hash verify + `os.replace`, or side-by-side mode | `backend/app/backup/restore.py` (M3, M6) | `S14` restore tests (M3, M6) |
| Tamper-Evident Audit Log | SHA-256 hash chain (`entry_hash = SHA256(prev_hash + canonical JSON)`) + SQLite `BEFORE UPDATE/DELETE` abort triggers | `backend/app/core/audit.py` (M1) | 1,000-entry chain & tamper test (M1) |
| Prompt Injection Defence | Boundary sanitization (`*_untrusted`), `tainted` marker detection, no text-to-action path, schema validation, fact-only posters | `backend/app/core/sanitize.py`, `agent/`, `awareness/safety.py` (M1–M7) | `S17` injection suite `I1`–`I12` (M5, M7) |
| API Key & Secret Hygiene | `.env` gitignored; `SecretStr` in settings; never logged, stored in DB, sent to UI, or sent in prompts; pre-commit `detect-secrets` | `backend/app/settings.py`, `.pre-commit-config.yaml` (M0–M1) | Pre-commit hook & settings mask test (M0–M1) |
| Simulator Safety | Refuses without `.cybersentinel_sandbox`, manifest check, and `LAB_MODE=true`; reversible byte transforms only | `lab/simulate.py` (M2) | Simulator safety tests (M2) |

## 3. Honest Residual Limitations

1. **Non-Immutable Backup Repository**: `./data/backup_repo/` resides on the same user-writable filesystem; malware running under the same user account could modify or delete objects and manifests together. Append-only semantics are an application convention, and hash chains are **tamper-evident**, not tamper-proof.
2. **Windows Symlink TOCTOU**: Windows lacks `O_NOFOLLOW`; checking `FILE_ATTRIBUTE_REPARSE_POINT` before open and `GetFinalPathNameByHandle` after open reduces but does not eliminate TOCTOU race risk.
3. **Collector & Process Attribution**: User-mode `psutil` polling (1s) can miss brief processes; file events do not identify the writing process natively; a privileged attacker can terminate the collector (detected only via `R7` silence).
4. **Slow Low-Volume Evasion & Semantic Tampering**: Attacks operating below rate thresholds (`S04`) or modifying document semantics without altering structure/entropy remain detectable only via canary/manual review.
5. **LLM Residual Risk**: Prompt-injection defences reduce risk on tested patterns (`I1`–`I12`) but cannot guarantee immunity against novel attacks.

## 4. Test Evidence

- **M0:** Secret scanning pre-commit configuration initialized (`detect-secrets` + `.gitignore` verification).
- **M1:** Verified 1,000-entry hash-chained audit verification, SQL `UPDATE`/`DELETE` trigger enforcement (`IntegrityError`), out-of-band raw DB tampering detection (`first_bad_id=500`), API auth matrix (`401`/`403`/`429`), secret masking (`configured` + `last4` only, full secrets absent from responses), and boundary sanitization (control/bidi stripping, caps, injection marker flagging).
- **M2:** Verified `SandboxFS` against 29 adversarial paths (traversal, UNC, ADS, Windows reserved device names, sentinel access, extension/size caps) + real Windows NTFS directory junction refusal/audit + static prohibition of raw `open(`/subprocess outside whitelisted modules; verified simulator safety refusal (`LAB_MODE=false`, missing manifest, non-sandbox, foreign file); verified HMAC empty-401 rejection, audit logging, and replay idempotency.
- **M3:** Verified `BackupStore` write-once deduplication & corruption refusal (`S13`), startup crash recovery (`S11`), 7-signal clean-point detection of pre-transformed `S12` files, 7-point approval validation + `S14` partial restoration preservation in `data/quarantine/`, and absence of any unrestricted HTTP restore route. Explicit documentation states the local store is tamper-evident by SHA-256 chain, **not** ransomware-proof or OS-immutable.
- **M4:** Verified open-incident deduplication under concurrent writers (`ux_inc_open_dedupe`), lifecycle transition enforcement, tainted prompt-injection propagation & sanitization in `incident_evidence`, strict process non-attribution (`temporal_correlation_only_no_kernel_pid_attribution`), 401/403/409/422 enforcement across incident/investigation routes, rejection of `mode='agent'` prior to M5, and absence of any open restore execution endpoint.
- **M5:** Verified complete `S17` prompt-injection suite (`I1`–`I12`) spanning sanitizer markers, unicode/bidi stripping, length caps, poster/rationale URL+path rejection, `FakeLLM` hijacked-model containment (blocked unknown tools, `X3` execute refusal, severity floor clamping), `PRAGMA query_only = ON` enforcement on `R0` read tools, cross-scope/cross-incident ID denial, S05 mixed-snapshot policy enforcement against `suspect`/untouched files, and AST verification confirming zero `subprocess`/`shutil` imports across `backend/app/agent/`.
- **M6:** Verified `S16` approval-bypass suite (`backend/tests/security/test_approval_bypass_s16.py`): rejected missing, pending, rejected (`409`), expired (`+45m` clock check), consumed (`409`/concurrent race allowing 1 winner), `plan_hash` mismatch (`422`), tampered `plan_json` sandbox escape, `suspect` snapshot candidates, agent `T17` self-approval/mismatched-ID calls (`E_POLICY_DENIED`), unauthenticated (`401`) and wrong/missing `Origin` (`403`) requests; verified partial failure (`S14`) preserves originals in `data/quarantine/` and routes incident to `needs_human`; rotated `CS_COLLECTOR_SECRET` cleanly.
- **M7:** Verified awareness poster safety scanner (`backend/app/awareness/safety.py` rejecting URLs, paths, emails, secrets, and `I3` injection markers with `422`), `publish_poster` human-approval enforcement prior to local simulated distribution (`409` otherwise), and one-time acknowledgement constraint (`409` duplicate).
- **M8:** Verified `#token=` URL fragment extraction into `sessionStorage` with immediate history strip, authorized REST/SSE client headers, escaped `UntrustedText` rendering, and masked runtime secret views (`last4` only).
- **M9:** Verified M8 overview/report/snapshot/lab API authorization (`401`/`403 E_LAB_DISABLED`), rejected & tampered approval protections (`422`/`409`), tainted S17 propagation checks, `85` offline security/integration/unit tests, `2` frontend Vitest suites, `pip check`, and live Gemini 4-pillar end-to-end execution.

## 5. Responsible Use & Key Rotation

- Run CyberSentinel **only** on authorized machines using synthetic data (`C:/CyberSentinelLab/sandbox`). Never place real confidential or personal data into prompts or the sandbox.
- **If an API key is ever exposed** in logs, screenshots, or chat:
  1. Immediately revoke and regenerate the key in Google AI Studio.
  2. Update `GEMINI_API_KEY` in local `.env` only.
  3. Rotate `CS_COLLECTOR_SECRET` and delete `./data/.api_token` (regenerated on next startup) if local tokens were exposed.

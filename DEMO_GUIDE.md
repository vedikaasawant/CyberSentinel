# CyberSentinel Live Demonstration Guide (5–7 Minutes)

**Title:** CyberSentinel — Agentic Cyber Resilience Platform  
**Tagline:** *Detect. Investigate. Educate. Recover.*

---

## Pre-Demo Checklist (30 Seconds)

1. Confirm `.env` contains your valid `GEMINI_API_KEY` and `LAB_MODE=true`.
2. Reset to a clean seeded synthetic sandbox before presenting (optional if starting fresh):
   ```powershell
   .\scripts\reset-lab.ps1
   ```
3. Launch the complete platform with one command:
   ```powershell
   .\start_demo.ps1
   ```
   This starts the FastAPI backend (`127.0.0.1:8787`), separate endpoint collector, initializes SQLite/WAL, and opens the React console with your session token loaded cleanly from the `#token=` URL fragment (immediately stripped from the address bar).

---

## Step-by-Step 4-Pillar Walkthrough

### Minute 0:00–1:00 — Platform Overview & Safe Sandbox Architecture
- Show the **Overview** dashboard:
  - Point out the four resilience pillars (**Detect**, **Investigate**, **Educate**, **Recover**), live **SSE** stream indicator, online collector heartbeat, and `LAB SANDBOX` indicator.
  - Emphasize that CyberSentinel watches only `C:\CyberSentinelLab\sandbox` (synthetic test documents) via `SandboxFS` and never touches personal user files.

### Minute 1:00–2:15 — Pillar 4 Setup & Pillar 1 (*Detect*)
1. Open **Backup and Recovery** and click **Run Backup Now**, then click **Verify** (`full SHA-256`).
   - Show the manifest file count, SHA-256 blob hashes, and honest note stating the local repository is write-once by application convention and tamper-evident (not hardware-immutable).
2. Open **Settings -> Synthetic Lab Simulations** and click **S01 · Ransomware Spike**.
   - Explain that `S01` runs benign reversible encryption + `.locked` renames + a synthetic ransom note *exclusively inside the authorized lab sandbox*.
3. Switch to **Endpoints -> Telemetry** or **Overview** to watch live collector events and rule detections (`R1` / `R2` / `R3` / `R4`) stream in via SSE.

### Minute 2:15–3:30 — Pillar 2 (*Investigate*)
1. Open **Incidents** and select the newly created **Ransomware Spike** incident.
   - Show **Timeline**, **Affected Files**, and **Collected Evidence**.
2. Click **Open AI Investigation Workspace** (or select **Agent Activity** in the sidebar):
   - Show the live **Gemini (`gemini-2.5-flash` / configured model)** run metrics: steps used, input/output tokens, circuit-breaker status, and findings.
   - Expand any step in the **Chronological Tool Call Trace** to show bounded read-only (`R0`) inspections, policy allow/deny verdicts, and evidence IDs — plus `UntrustedText` containment blocks.

### Minute 3:30–5:00 — Pillar 4 (*Recover*)
1. Navigate to **Approvals** and select the pending `restore` approval.
   - Highlight the cryptographic **Plan Integrity Hash (`plan_hash`)**, the **Verified Candidate File Plan** table (with clean-point 7-signal scoring verdicts), and the explicit separation between trusted DB hashes and untrusted AI rationale.
2. Select **in_place**, enter an approval note, and click **Approve & Execute**.
   - Watch **Restoration Execution & SHA-256 Verification** complete within ~1 second:
     - Displays measured **RTO**, **Data Loss Window**, **Preserved Quarantine Folder** (`data/quarantine/...`), and green **SHA-256 Match** badges for every restored synthetic file.

### Minute 5:00–6:30 — Pillar 3 (*Educate*) & Verifiable Audit Trail
1. Open **Awareness Studio**:
   - Select the ransomware incident, choose **Ransomware Alert**, and click **Generate Poster** (with Gemini AI checked).
   - Point out the live **SVG Poster Preview**, editable copy sections, and **Safety Filter: PASSED** check (rejects URLs, local paths, emails, secrets, and prompt injections).
   - Click **Request Publish Approval**, approve it in **Approvals**, return to **Awareness Studio**, click **Distribute to Simulated Inbox**, and **Acknowledge Micro-Action** as a simulated staff recipient.
   - Click **SVG** or **Print HTML** to show print-ready export artifacts.
2. Open **Reports** to show the deterministic DB-verified Markdown/HTML report + `facts_sha256` digest, and open **Audit Log -> Verify Hash Chain** to confirm `Chain verification: VALID`.

---

## Clean Shutdown After Demo

```powershell
.\stop_demo.ps1
```
To reset the synthetic lab for the next demonstration:
```powershell
.\scripts\reset-lab.ps1
```

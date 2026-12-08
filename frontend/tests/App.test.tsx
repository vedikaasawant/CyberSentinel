import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";
import { RouteErrorBoundary } from "../src/components/RouteErrorBoundary";
import { ApproveActionButton } from "../src/components/UiPrimitives";

function mockFullConsoleApi() {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.endsWith("/api/v1/stream")) {
      return new Response(null, { status: 204 });
    }
    if (url.endsWith("/api/v1/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          version: "0.1.0",
          db_ok: true,
          collector_status: "online",
          llm_status: "configured",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/overview")) {
      return new Response(
        JSON.stringify({
          endpoints: { total: 1, online: 1, last_heartbeat_age_s: 1.5, primary_status: "online" },
          incidents: {
            active_total: 1,
            critical_high: 1,
            open_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
            all_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
          },
          pending_approvals: 1,
          backup: {
            last_snapshot: {
              id: "01TESTSNAP0000000000000001",
              status: "completed",
              integrity_status: "verified",
              file_count: 15,
              completed_at: "2026-12-06T12:00:00Z",
              last_verified_at: "2026-12-06T12:01:00Z",
            },
          },
          recovery: null,
          agent: {
            analysis_mode: "auto",
            provider: "gemini",
            model: "gemini-2.5-flash",
            configured: true,
            circuit_state: "closed",
            tokens_today: 240,
            budget_today: 200000,
          },
          recent_incidents: [
            {
              id: "01TESTINC00000000000000001",
              title: "Synthetic ransomware spike detected",
              category: "ransomware",
              status: "recommending",
              severity: "critical",
              analysis_mode: "agent",
              detected_at: "2026-12-06T12:02:00Z",
            },
          ],
          recent_detections: [],
          recent_activity: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/snapshots?")) {
      const qs = new URL(url, "http://localhost").searchParams;
      const offset = Number(qs.get("offset") ?? "0");
      const before = qs.get("before") ?? "";
      const olderItem = {
        id: "01TESTSNAP0000000000000000",
        scope_id: "01TESTSCOPE000000000000001",
        scope_label: "Synthetic Lab",
        status: "complete",
        integrity_status: "sampled_ok",
        file_count: 15,
        total_bytes: 2048,
        started_at: "2026-12-07T16:20:20Z",
        completed_at: "2026-12-07T16:20:22Z",
        last_verified_at: "2026-12-07T16:20:25Z",
      };
      const newerItem = {
        id: "01TESTSNAP0000000000000001",
        scope_id: "01TESTSCOPE000000000000001",
        scope_label: "Synthetic Lab",
        status: "complete",
        integrity_status: "full_ok",
        file_count: 1,
        total_bytes: 512,
        started_at: "2026-12-07T15:00:00Z",
        completed_at: "2026-12-07T15:00:02Z",
        last_verified_at: "2026-12-07T15:00:05Z",
      };
      return new Response(
        JSON.stringify({
          items: offset > 0 || before ? [olderItem] : [newerItem],
          total: before ? 1 : 51,
          total_all: 51,
          verified_total: 2,
          limit: 50,
          offset,
          has_more: offset === 0 && !before,
          next_offset: offset === 0 && !before ? 50 : null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/api/v1/snapshots/01TESTSNAP0000000000000001")) {
      return new Response(
        JSON.stringify({
          snapshot: {
            id: "01TESTSNAP0000000000000001",
            scope_id: "01TESTSCOPE000000000000001",
            status: "complete",
            integrity_status: "full_ok",
            file_count: 1,
            total_bytes: 512,
            manifest_sha256: "a".repeat(64),
            prev_manifest_sha256: null,
            completed_at: "2026-12-07T15:00:02Z",
            last_verified_at: "2026-12-07T15:00:05Z",
            repo_rel_dir: "snapshots/01TESTSNAP0000000000000001",
            immutability_note: "Tamper-evident SHA-256 chain.",
          },
          verifications: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/snapshots/01TESTSNAP0000000000000001/files")) {
      // Exact backend response schema from list_snapshot_files (no rel_path or blob_sha256)
      return new Response(
        JSON.stringify({
          items: [
            {
              file_id: "01FILE00000000000000000001",
              rel_path_untrusted: "finance/q4_summary.csv",
              sha256: "b".repeat(64),
              size_bytes: 512,
              mtime: "2026-12-07T15:00:00Z",
              entropy: 3.1,
              ftype: "csv",
              structure_ok: true,
              object_rel_path: "objects/9b/8c/9b8c7d6e",
            },
          ],
          next_cursor: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/settings")) {
      return new Response(
        JSON.stringify({
          runtime: {
            cs_env: "dev",
            cs_bind_host: "0.0.0.0",
            cs_port: 8080,
            cs_sandbox_root: "/var/cybersentinel/sandbox",
            lab_mode: true,
            agent_max_steps: 14,
            agent_max_seconds: 120,
            agent_max_tokens_in: 60000,
            daily_token_budget: 300000,
          },
          settings: {
            analysis_mode: { value: "auto", updated_at: "2026-12-06T12:00:00Z", updated_by: "system" },
            llm_provider: { value: "gemini", updated_at: "2026-12-06T12:00:00Z", updated_by: "system" },
          },
          secrets: {
            gemini_api_key: { configured: false, last4: null },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/rules")) {
      // Exact backend DetectionRuleOut schema (severity_floor + family + mitre_technique)
      return new Response(
        JSON.stringify([
          {
            id: "R1",
            name: "Rapid File Modification Burst",
            family: "file_activity",
            severity_floor: "high",
            mitre_technique: "T1486",
            params: {},
            enabled: true,
            version: 1,
            updated_at: "2026-12-06T12:00:00Z",
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/agent/status")) {
      // Exact backend GET /agent/status schema (uses `circuit`, model can be null)
      return new Response(
        JSON.stringify({
          queue: { queued: 0, running: 0, dead: 0 },
          analysis_mode: "auto",
          worker_mode: "agent_with_baseline_fallback",
          circuit: { state: "closed", opens_at: null },
          tokens_today: 0,
          budget_today: 300000,
          provider: "gemini",
          model: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/llm/status")) {
      return new Response(
        JSON.stringify({
          provider: "gemini",
          model: "gemini-2.5-flash",
          configured: false,
          circuit: "closed",
          tokens_today: 0,
          budget_today: 300000,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/audit?limit=100")) {
      // Includes nullable target_type/target_id per AuditEntryOut
      return new Response(
        JSON.stringify({
          items: [
            {
              id: 1,
              ts: "2026-12-07T15:00:00Z",
              actor: "system",
              actor_type: "system",
              action: "db.initialized",
              target_type: null,
              target_id: null,
              details: {},
              prev_hash: "0".repeat(64),
              entry_hash: "f".repeat(64),
            },
          ],
          next_cursor: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/backup/schedule")) {
      return new Response(JSON.stringify({ interval_s: 600, enabled: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/api/v1/approvals/01TESTAPPR0000000000000001")) {
      return new Response(
        JSON.stringify({
          approval: {
            id: "01TESTAPPR0000000000000001",
            kind: "restore",
            incident_id: "01TESTINC00000000000000001",
            subject_id: "01TESTREC00000000000000001",
            status: "expired",
            requested_by: "agent",
            restore_mode: "in_place",
            plan_hash: "a".repeat(64),
            plan_hash_valid: true,
            decided_by: null,
            decided_at: null,
            decision_reason: null,
            expires_at: "2026-12-07T16:55:00Z",
            consumed_at: null,
            created_at: "2026-12-07T16:25:00Z",
          },
          incident: {
            id: "01TESTINC00000000000000001",
            title: "Synthetic ransomware spike detected",
            category: "ransomware_like",
            status: "needs_human",
            severity: "critical",
          },
          plan: { items: [] },
          recommendation: null,
          verdict_items: [
            {
              file_id: "01FILE00000000000000000001",
              snapshot_id: "01TESTSNAP0000000000000001",
              verdict: "clean",
              score: 98.5,
              signals: {},
              accepted_unverified: false,
              rel_path_untrusted: "finance/q4_summary.csv",
              snapshot_completed_at: "2026-12-07T15:00:02Z",
              snapshot_integrity_status: "full_ok",
            },
          ],
          restoration: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/approvals")) {
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "01TESTAPPR0000000000000001",
              kind: "restore",
              incident_id: "01TESTINC00000000000000001",
              subject_id: "01TESTREC00000000000000001",
              status: "expired",
              restore_mode: "in_place",
              plan_hash: "a".repeat(64),
              expires_at: "2026-12-07T16:55:00Z",
              decided_by: null,
              decided_at: null,
              decision_reason: null,
              consumed_at: null,
              created_at: "2026-12-07T16:25:00Z",
              incident_title: "Synthetic ransomware spike detected",
              incident_severity: "critical",
              file_count: 1,
              snapshot_ids: ["01TESTSNAP0000000000000001"],
            },
          ],
          total: 1,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ items: [], total: 0 }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
}

describe("App M8 console shell, API contracts, and crash recovery", () => {
  afterEach(() => {
    cleanup();
    window.sessionStorage.clear();
    window.location.hash = "";
    vi.restoreAllMocks();
  });

  it("renders navigation and displays health from /api/v1/health", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: "ok",
          version: "0.1.0",
          db_ok: false,
          collector_status: "inactive",
          llm_status: "unconfigured",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    render(<App />);

    expect(screen.getByText("CyberSentinel")).toBeInTheDocument();
    expect(screen.getByText("Backup and Recovery")).toBeInTheDocument();
    expect(screen.getByText("Audit Log")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getAllByText("v0.1.0").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText("not initialized")).toBeInTheDocument();
  });

  it("navigates across all primary CyberSentinel routes cleanly including snapshot files, audit nulls, and settings", async () => {
    window.sessionStorage.setItem("cybersentinel_operator_token", "test-token-123");
    mockFullConsoleApi();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("present")).toBeInTheDocument();
      expect(screen.getByText("LLM: configured")).toBeInTheDocument();
      expect(screen.getByText("Synthetic ransomware spike detected")).toBeInTheDocument();
    });

    // View all button navigates cleanly without blank screen
    fireEvent.click(screen.getByRole("button", { name: "View all" }));
    await waitFor(() => {
      expect(screen.getAllByText("Incidents").length).toBeGreaterThanOrEqual(1);
    });

    const routeChecks: Array<[string, string]> = [
      ["Endpoints", "Endpoints"],
      ["Approvals", "Human Approval Queue"],
      ["Backup and Recovery", "finance/q4_summary.csv"],
      ["Awareness Studio", "Incident-Driven Security Poster & Campaign Studio"],
      ["Agent Activity", "AI Investigation Workspace"],
      ["Reports", "Persisted Incident Reports"],
      ["Audit Log", "db.initialized"],
      ["Settings", "Rapid File Modification Burst"],
    ];

    for (const [navLabel, expectedText] of routeChecks) {
      fireEvent.click(screen.getByRole("button", { name: navLabel }));
      await waitFor(() => {
        expect(screen.getAllByText(expectedText).length).toBeGreaterThanOrEqual(1);
      });
    }

    // Verify Integrity Verified counter does not stay stuck at 0/50 and pagination reaches older snapshots
    fireEvent.click(screen.getByRole("button", { name: "Backup and Recovery" }));
    await waitFor(() => {
      expect(screen.getByText("2/51")).toBeInTheDocument();
      expect(screen.getByText("Showing 1–1 of 51")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => {
      expect(screen.getByText("Showing 51–51 of 51")).toBeInTheDocument();
      expect(screen.getAllByText(/01TESTSNAP0000/).length).toBeGreaterThanOrEqual(1);
    });

    // Verify expired approval explains why Approve is unavailable and exposes fresh recommendation + snapshot link
    fireEvent.click(screen.getByRole("button", { name: "Approvals" }));
    await waitFor(() => {
      expect(screen.getByText("Approval decision unavailable (status: expired)")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Request Fresh Recommendation (AI)" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /Inspect Snapshot 01TESTSNAP/ })).toBeInTheDocument();
    });

    // Verify Guided Demo 9-step workflow loads cleanly
    fireEvent.click(screen.getByRole("button", { name: "Guided Demo" }));
    await waitFor(() => {
      expect(screen.getByText("Guided End-to-End Resilience Walkthrough")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "1. Readiness" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "9. Report" })).toBeInTheDocument();
    });
  });

  it("handles empty / partial overview payloads without crashing", async () => {
    window.sessionStorage.setItem("cybersentinel_operator_token", "test-token-123");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/api/v1/stream")) return new Response(null, { status: 204 });
      if (url.endsWith("/api/v1/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            version: "0.1.0",
            db_ok: true,
            collector_status: "online",
            llm_status: "unconfigured",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/overview")) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ items: [], total: 0 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Security Operations Overview")).toBeInTheDocument();
      expect(screen.getByText("No audit entries recorded yet.")).toBeInTheDocument();
    });
  });

  it("renders RouteErrorBoundary recovery card instead of a blank screen on component errors", () => {
    const Boom = () => {
      throw new Error("Simulated slice crash");
    };
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const onReset = vi.fn();

    render(
      <RouteErrorBoundary routeKey="Backup and Recovery" onResetOverview={onReset}>
        <Boom />
      </RouteErrorBoundary>,
    );

    expect(screen.getByText("Unable to render Backup and Recovery view")).toBeInTheDocument();
    expect(screen.getByText("Simulated slice crash")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Return to Overview" }));
    expect(onReset).toHaveBeenCalledTimes(1);
    spy.mockRestore();
  });

  it("renders ApproveActionButton with navy-blue background, white text, visible border, and checkmark", () => {
    const onApprove = vi.fn();
    render(<ApproveActionButton label="Approve & Execute" onClick={onApprove} />);
    const btn = screen.getByRole("button", { name: "Approve & Execute" });
    expect(btn).toBeInTheDocument();
    expect(btn.className).toContain("bg-[#1f4e79]");
    expect(btn.className).toContain("text-white");
    expect(btn.className).toContain("border-[#143758]");
    expect(btn.querySelector("svg")).not.toBeNull();
    fireEvent.click(btn);
    expect(onApprove).toHaveBeenCalledTimes(1);
  });
});

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";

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
    if (url.includes("/api/v1/settings")) {
      return new Response(
        JSON.stringify({
          runtime: {
            cs_env: "dev",
            cs_bind_host: "127.0.0.1",
            cs_port: 8787,
            cs_sandbox_root: "C:/CyberSentinelLab/sandbox",
            lab_mode: true,
            agent_max_steps: 10,
            agent_max_seconds: 90,
            agent_max_tokens_in: 12000,
            daily_token_budget: 200000,
          },
          settings: {
            analysis_mode: { value: "auto", updated_at: "2026-12-06T12:00:00Z", updated_by: "system" },
            llm_provider: { value: "gemini", updated_at: "2026-12-06T12:00:00Z", updated_by: "system" },
          },
          secrets: {
            gemini_api_key: { configured: true, last4: "TEST" },
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/rules")) {
      return new Response(
        JSON.stringify([
          {
            id: "R1",
            name: "Rapid File Modification Burst",
            severity: "high",
            enabled: true,
            description: "Flags rapid file writes within protected scopes.",
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/agent/status") || url.includes("/api/v1/llm/status")) {
      return new Response(
        JSON.stringify({
          analysis_mode: "auto",
          provider: "gemini",
          model: "gemini-2.5-flash",
          configured: true,
          circuit_breaker: { state: "closed", failure_count: 0 },
          tokens_today: 240,
          daily_token_budget: 200000,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.includes("/api/v1/backup/schedule")) {
      return new Response(JSON.stringify({ interval_s: 300, enabled: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/api/v1/audit/verify")) {
      return new Response(
        JSON.stringify({
          ok: true,
          checked: 12,
          first_bad_id: null,
          reason: null,
          tamper_model: "tamper-evident SHA-256 hash chain",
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

describe("App M8 console shell and navigation", () => {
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

  it("navigates across all primary CyberSentinel routes cleanly", async () => {
    window.sessionStorage.setItem("cybersentinel_operator_token", "test-token-123");
    mockFullConsoleApi();

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("present")).toBeInTheDocument();
      expect(screen.getByText("LLM: configured")).toBeInTheDocument();
      expect(screen.getByText("Synthetic ransomware spike detected")).toBeInTheDocument();
    });

    const routeChecks: Array<[string, string]> = [
      ["Endpoints", "Endpoints"],
      ["Incidents", "Incidents"],
      ["Approvals", "Human Approval Queue"],
      ["Backup and Recovery", "Backup Snapshots"],
      ["Awareness Studio", "Incident-Driven Security Poster & Campaign Studio"],
      ["Agent Activity", "AI Investigation Workspace"],
      ["Reports", "Persisted Incident Reports"],
      ["Audit Log", "Hash-Chained Audit Ledger"],
      ["Settings", "Detection Rules Engine (R1–R8)"],
    ];

    for (const [navLabel, expectedText] of routeChecks) {
      fireEvent.click(screen.getByRole("button", { name: navLabel }));
      await waitFor(() => {
        expect(screen.getAllByText(expectedText).length).toBeGreaterThanOrEqual(1);
      });
    }
  });
});

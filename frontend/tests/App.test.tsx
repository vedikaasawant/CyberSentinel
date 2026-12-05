import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/app/App";

describe("App M0 shell", () => {
  afterEach(() => {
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
      expect(screen.getByText("v0.1.0")).toBeInTheDocument();
    });
    expect(screen.getByText("not initialized")).toBeInTheDocument();
  });

  it("displays SQLite database as present when health reports db_ok true", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: "ok",
          version: "0.1.0",
          db_ok: true,
          collector_status: "inactive",
          llm_status: "configured",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("present")).toBeInTheDocument();
    });
    expect(screen.getByText("LLM: configured")).toBeInTheDocument();
  });
});

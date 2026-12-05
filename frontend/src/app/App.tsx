import { useEffect, useState } from "react";

export interface HealthPayload {
  status: string;
  version: string;
  db_ok: boolean;
  collector_status: string;
  llm_status: string;
}

const NAV_GROUPS = [
  {
    label: "Operate",
    items: ["Overview", "Endpoints", "Incidents", "Approvals"],
  },
  {
    label: "Resilience",
    items: ["Backup and Recovery", "Awareness Studio"],
  },
  {
    label: "Intelligence",
    items: ["Agent Activity", "Reports"],
  },
  {
    label: "System",
    items: ["Audit Log", "Settings"],
  },
] as const;

export function App() {
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch("/api/v1/health")
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return (await res.json()) as HealthPayload;
      })
      .then((data) => {
        if (active) {
          setHealth(data);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Health check failed");
        }
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-[var(--cs-bg)] text-[var(--cs-text)]">
      <header className="h-12 bg-[var(--cs-surface)] border-b border-[var(--cs-border)] px-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <span className="font-semibold text-[15px] tracking-tight">CyberSentinel</span>
          <span className="text-[12px] text-[var(--cs-text-muted)] border-l border-[var(--cs-border)] pl-3">
            Endpoint: {health ? health.collector_status : "—"}
          </span>
        </div>
        <div className="flex items-center gap-4 text-[12px] text-[var(--cs-text-muted)]">
          <span>LLM: {health ? health.llm_status : "—"}</span>
          <span>
            API:{" "}
            <strong className="font-medium text-[var(--cs-text)]">
              {health ? health.status : error ? "unreachable" : "checking"}
            </strong>
          </span>
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        <nav
          aria-label="Primary navigation"
          className="w-[216px] shrink-0 bg-[var(--cs-surface)] border-r border-[var(--cs-border)] py-4 px-3 flex flex-col gap-5"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-2 pb-1 text-[12px] font-medium text-[var(--cs-text-muted)]">
                {group.label}
              </div>
              <ul className="space-y-0.5">
                {group.items.map((item) => (
                  <li key={item}>
                    <span
                      className={`block px-2 py-1.5 rounded-[4px] text-[13px] ${
                        item === "Overview"
                          ? "bg-[#eef3f8] text-[var(--cs-accent)] font-medium"
                          : "text-[var(--cs-text-muted)]"
                      }`}
                    >
                      {item}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <main className="flex-1 p-6 max-w-[1440px]">
          <div className="border-b border-[var(--cs-border)] pb-3 mb-4 flex items-baseline justify-between">
            <div>
              <h1 className="text-[20px] font-semibold leading-tight">Overview</h1>
              <p className="text-[13px] text-[var(--cs-text-muted)] mt-1">
                Milestone M0 foundation shell — live telemetry, backups, and agent modules attach in M1–M8.
              </p>
            </div>
            <span className="font-mono-tabular text-[12px] text-[var(--cs-text-muted)]">
              v{health ? health.version : "—"}
            </span>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-4 border border-[var(--cs-sev-critical)] bg-[var(--cs-sev-critical-bg)] text-[var(--cs-sev-critical)] px-3 py-2 rounded-[4px] text-[13px]"
            >
              API health check unavailable ({error}).
            </div>
          )}

          <section
            aria-label="Runtime status"
            className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px]"
          >
            <div className="px-4 py-2.5 border-b border-[var(--cs-border)] text-[14px] font-medium">
              System readiness
            </div>
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[var(--cs-border)] text-[12px] text-[var(--cs-text-muted)]">
                  <th className="py-2 px-4 font-medium">Subsystem</th>
                  <th className="py-2 px-4 font-medium">Observed state</th>
                  <th className="py-2 px-4 font-medium">Target milestone</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--cs-border)]">
                <tr className="h-9">
                  <td className="px-4">API server</td>
                  <td className="px-4 font-mono-tabular">{health ? health.status : "—"}</td>
                  <td className="px-4 text-[var(--cs-text-muted)]">M0</td>
                </tr>
                <tr className="h-9">
                  <td className="px-4">SQLite database</td>
                  <td className="px-4 font-mono-tabular">
                    {health ? (health.db_ok ? "present" : "not initialized") : "—"}
                  </td>
                  <td className="px-4 text-[var(--cs-text-muted)]">M1</td>
                </tr>
                <tr className="h-9">
                  <td className="px-4">Endpoint collector</td>
                  <td className="px-4 font-mono-tabular">{health ? health.collector_status : "—"}</td>
                  <td className="px-4 text-[var(--cs-text-muted)]">M2</td>
                </tr>
                <tr className="h-9">
                  <td className="px-4">LLM provider</td>
                  <td className="px-4 font-mono-tabular">{health ? health.llm_status : "—"}</td>
                  <td className="px-4 text-[var(--cs-text-muted)]">M5</td>
                </tr>
              </tbody>
            </table>
          </section>
        </main>
      </div>
    </div>
  );
}

export default App;

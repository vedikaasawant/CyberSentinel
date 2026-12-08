import { useEffect, useState } from "react";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Archive,
  BookOpen,
  Bot,
  CheckSquare,
  Compass,
  FileText,
  KeyRound,
  LayoutDashboard,
  Radio,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import {
  bootstrapTokenFromUrlHash,
  getStoredToken,
  setStoredToken,
} from "../lib/api";
import { RouteErrorBoundary } from "../components/RouteErrorBoundary";
import { subscribeSseStream } from "../lib/sse";
import type { HealthPayload } from "../lib/types";
import { AgentWorkspacePage } from "../routes/AgentWorkspacePage";
import { ApprovalsPage } from "../routes/ApprovalsPage";
import { AwarenessStudioPage } from "../routes/AwarenessStudioPage";
import { BackupsPage } from "../routes/BackupsPage";
import { EndpointsPage } from "../routes/EndpointsPage";
import { GuidedDemoPage } from "../routes/GuidedDemoPage";
import { IncidentsPage } from "../routes/IncidentsPage";
import { OverviewPage } from "../routes/OverviewPage";
import { ReportsAuditPage } from "../routes/ReportsAuditPage";
import { SettingsLabPage } from "../routes/SettingsLabPage";

type RouteKey =
  | "Guided Demo"
  | "Overview"
  | "Endpoints"
  | "Incidents"
  | "Approvals"
  | "Backup and Recovery"
  | "Awareness Studio"
  | "Agent Activity"
  | "Reports"
  | "Audit Log"
  | "Settings";

const NAV_GROUPS: Array<{
  label: string;
  items: Array<{ key: RouteKey; icon: typeof LayoutDashboard }>;
}> = [
  {
    label: "Operate",
    items: [
      { key: "Guided Demo", icon: Compass },
      { key: "Overview", icon: LayoutDashboard },
      { key: "Endpoints", icon: Server },
      { key: "Incidents", icon: ShieldAlert },
      { key: "Approvals", icon: CheckSquare },
    ],
  },
  {
    label: "Resilience",
    items: [
      { key: "Backup and Recovery", icon: Archive },
      { key: "Awareness Studio", icon: BookOpen },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { key: "Agent Activity", icon: Bot },
      { key: "Reports", icon: FileText },
    ],
  },
  {
    label: "System",
    items: [
      { key: "Audit Log", icon: ShieldCheck },
      { key: "Settings", icon: Settings },
    ],
  },
];

const ROUTE_SUBTITLES: Record<RouteKey, string> = {
  "Guided Demo":
    "Step-by-step live walkthrough — Readiness · Backup · Attack · Detect · Investigate · Approve · Recover · Educate · Report",
  Overview: "Four-pillar cyber resilience posture — Detect · Investigate · Educate · Recover",
  Endpoints: "Live collector heartbeats, bounded sandbox telemetry, and file baseline inventory",
  Incidents: "Detection correlation, evidence timeline, and incident lifecycle control",
  Approvals: "Cryptographic plan-hash human authorization and SHA-256 verified restoration",
  "Backup and Recovery": "Content-addressed local backup snapshots, manifests, and integrity checks",
  "Awareness Studio": "Incident-linked security poster builder, safety filter, and local campaign inbox",
  "Agent Activity": "AI investigation workspace, bounded tool trace, and verification discipline",
  Reports: "Deterministic verified incident reports with Markdown and print/PDF export",
  "Audit Log": "Tamper-evident SHA-256 hash-chained ledger of every security and agent action",
  Settings: "Runtime configuration, credential masking, detection rules R1–R8, and lab simulations",
};

function CyberSentinelShell() {
  const qc = useQueryClient();
  const [route, setRoute] = useState<RouteKey>("Overview");
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [selectedInvestigationId, setSelectedInvestigationId] = useState("");
  const [selectedSnapshotId, setSelectedSnapshotId] = useState("");
  const [selectedApprovalId, setSelectedApprovalId] = useState("");
  const [token, setToken] = useState<string>(() => bootstrapTokenFromUrlHash() || getStoredToken());
  const [tokenDraft, setTokenDraft] = useState("");
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  useEffect(() => {
    let active = true;
    const loadHealth = () => {
      fetch("/api/v1/health")
        .then(async (res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          return (await res.json()) as HealthPayload;
        })
        .then((data) => {
          if (active) {
            setHealth(data);
            setHealthError(null);
          }
        })
        .catch((err: unknown) => {
          if (active) {
            setHealthError(err instanceof Error ? err.message : "Health check failed");
          }
        });
    };
    loadHealth();
    const timer = window.setInterval(loadHealth, 12000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (!token) {
      setSseConnected(false);
      return;
    }
    const stop = subscribeSseStream(
      (msg) => {
        if (msg.event.startsWith("incident") || msg.event.startsWith("detection")) {
          void qc.invalidateQueries({ queryKey: ["overview"] });
          void qc.invalidateQueries({ queryKey: ["incidents"] });
        }
        if (msg.event.startsWith("agent")) {
          void qc.invalidateQueries({ queryKey: ["investigations"] });
          void qc.invalidateQueries({ queryKey: ["overview"] });
        }
        if (msg.event.startsWith("approval") || msg.event.startsWith("restore")) {
          void qc.invalidateQueries({ queryKey: ["approvals"] });
          void qc.invalidateQueries({ queryKey: ["overview"] });
        }
        if (msg.event.startsWith("backup") || msg.event.startsWith("snapshot")) {
          void qc.invalidateQueries({ queryKey: ["snapshots"] });
        }
        if (msg.event.startsWith("poster")) {
          void qc.invalidateQueries({ queryKey: ["posters"] });
          void qc.invalidateQueries({ queryKey: ["campaigns"] });
        }
        if (msg.event.startsWith("heartbeat")) {
          void qc.invalidateQueries({ queryKey: ["endpoints"] });
        }
      },
      (connected) => setSseConnected(connected),
    );
    return stop;
  }, [token, qc]);

  function handleSaveToken(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = tokenDraft.trim();
    if (!trimmed) return;
    setStoredToken(trimmed);
    setToken(trimmed);
    setTokenDraft("");
    void qc.invalidateQueries();
  }

  function handleSignOut() {
    setStoredToken("");
    setToken("");
    qc.clear();
  }

  return (
    <div className="min-h-screen flex flex-col bg-[var(--cs-bg)] text-[var(--cs-text)]">
      <header className="h-12 bg-[var(--cs-surface)] border-b border-[var(--cs-border)] px-4 flex items-center justify-between gap-4 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-[var(--cs-accent)]" />
            <span className="font-semibold text-[15px] tracking-tight">CyberSentinel</span>
          </div>
          <span className="hidden sm:inline text-[11px] uppercase tracking-wider px-2 py-0.5 rounded bg-[#eef4fb] text-[var(--cs-accent)] border border-[#cfe0f5] font-semibold">
            Lab Sandbox
          </span>
          <span className="text-[12px] text-[var(--cs-text-muted)] border-l border-[var(--cs-border)] pl-3 truncate">
            Endpoint: {health ? health.collector_status : "—"}
          </span>
        </div>

        <div className="flex items-center gap-3.5 text-[12px] text-[var(--cs-text-muted)] shrink-0">
          <span className="inline-flex items-center gap-1">
            <Radio
              className={`w-3.5 h-3.5 ${
                sseConnected ? "text-[var(--cs-sev-ok)]" : "text-[var(--cs-text-muted)]"
              }`}
            />
            {sseConnected ? "Live SSE" : "SSE idle"}
          </span>
          <span>LLM: {health ? health.llm_status : "—"}</span>
          <span>
            API:{" "}
            <strong className="font-medium text-[var(--cs-text)]">
              {health ? health.status : healthError ? "unreachable" : "checking"}
            </strong>
          </span>
          <span>
            DB:{" "}
            <strong className="font-medium text-[var(--cs-text)]">
              {health ? (health.db_ok ? "present" : "not initialized") : "—"}
            </strong>
          </span>
          {token && (
            <button
              type="button"
              onClick={handleSignOut}
              className="text-[11px] px-2 py-0.5 border border-[var(--cs-border)] rounded hover:bg-[#f6f7f9]"
            >
              Lock UI
            </button>
          )}
        </div>
      </header>

      <div className="flex flex-1 min-h-0">
        <nav
          aria-label="Primary navigation"
          className="w-[224px] shrink-0 bg-[var(--cs-surface)] border-r border-[var(--cs-border)] py-4 px-3 flex flex-col justify-between gap-4"
        >
          <div className="space-y-5">
            {NAV_GROUPS.map((group) => (
              <div key={group.label}>
                <div className="px-2 pb-1 text-[11px] uppercase tracking-wider font-semibold text-[var(--cs-text-muted)]">
                  {group.label}
                </div>
                <ul className="space-y-0.5">
                  {group.items.map(({ key, icon: Icon }) => {
                    const active = route === key;
                    return (
                      <li key={key}>
                        <button
                          type="button"
                          onClick={() => setRoute(key)}
                          className={`w-full flex items-center gap-2 px-2.5 py-1.5 rounded-[4px] text-[13px] text-left transition-colors ${
                            active
                              ? "bg-[#eef3f8] text-[var(--cs-accent)] font-medium"
                              : "text-[var(--cs-text-muted)] hover:bg-[#f6f7f9] hover:text-[var(--cs-text)]"
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0" />
                          <span>{key}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </div>

          <div className="border-t border-[var(--cs-border)] pt-3 px-2 text-[11px] text-[var(--cs-text-muted)] space-y-1">
            <div className="font-medium text-[var(--cs-text)]">Detect · Investigate</div>
            <div>Educate · Recover</div>
            <div className="font-mono-tabular pt-1">v{health ? health.version : "—"}</div>
          </div>
        </nav>

        <main className="flex-1 p-6 max-w-[1440px] min-w-0 overflow-y-auto">
          <div className="border-b border-[var(--cs-border)] pb-3 mb-5 flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <div className="flex items-center gap-2 text-[11px] uppercase tracking-wider text-[var(--cs-text-muted)]">
                <Activity className="w-3.5 h-3.5" />
                <span>Console</span>
                <span>/</span>
                <span>{route}</span>
              </div>
              <h1 className="text-[20px] font-semibold leading-tight mt-0.5">{route}</h1>
              <p className="text-[13px] text-[var(--cs-text-muted)] mt-0.5">
                {ROUTE_SUBTITLES[route]}
              </p>
            </div>
            <span className="font-mono-tabular text-[12px] text-[var(--cs-text-muted)]">
              v{health ? health.version : "—"}
            </span>
          </div>

          {healthError && (
            <div
              role="alert"
              className="mb-4 border border-[var(--cs-sev-critical)] bg-[var(--cs-sev-critical-bg)] text-[var(--cs-sev-critical)] px-3 py-2 rounded-[4px] text-[13px]"
            >
              API health check unavailable ({healthError}).
            </div>
          )}

          {!token ? (
            <div className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px] p-5 max-w-[640px] space-y-3">
              <div className="flex items-center gap-2 font-semibold text-[15px]">
                <KeyRound className="w-4 h-4 text-[var(--cs-accent)]" />
                <span>Operator Session Authentication</span>
              </div>
              <p className="text-[13px] text-[var(--cs-text-muted)]">
                Protected CyberSentinel endpoints require an operator API token (
                <code className="font-mono-tabular bg-[#f0f2f5] px-1.5 py-0.5 rounded">
                  X-CS-Token
                </code>
                ). Run{" "}
                <code className="font-mono-tabular bg-[#f0f2f5] px-1.5 py-0.5 rounded">
                  .\start_demo.ps1
                </code>{" "}
                locally, paste{" "}
                <code className="font-mono-tabular bg-[#f0f2f5] px-1.5 py-0.5 rounded">
                  data/.api_token
                </code>
                , or enter your{" "}
                <code className="font-mono-tabular bg-[#f0f2f5] px-1.5 py-0.5 rounded">
                  CS_API_TOKEN
                </code>{" "}
                variable on hosted deployments.
              </p>
              <form onSubmit={handleSaveToken} className="flex items-center gap-2">
                <input
                  type="password"
                  aria-label="Operator API token"
                  placeholder="Paste operator API token..."
                  value={tokenDraft}
                  onChange={(e) => setTokenDraft(e.target.value)}
                  className="flex-1 text-[13px] border border-[var(--cs-border)] rounded-[4px] px-3 py-1.5 bg-white font-mono-tabular"
                />
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[13px] font-medium hover:opacity-95"
                >
                  Authenticate
                </button>
              </form>
            </div>
          ) : (
            <RouteErrorBoundary routeKey={route} onResetOverview={() => setRoute("Overview")}>
              {route === "Guided Demo" && (
                <GuidedDemoPage
                  selectedIncidentId={selectedIncidentId}
                  onSelectIncident={setSelectedIncidentId}
                  onOpenRoute={(next) => setRoute(next as RouteKey)}
                  onOpenSnapshot={(snapId) => {
                    setSelectedSnapshotId(snapId);
                    setRoute("Backup and Recovery");
                  }}
                  onOpenApproval={(apprId) => {
                    setSelectedApprovalId(apprId);
                    setRoute("Approvals");
                  }}
                  onOpenWorkspace={(invId) => {
                    if (invId) setSelectedInvestigationId(invId);
                    setRoute("Agent Activity");
                  }}
                />
              )}
              {route === "Overview" && (
                <OverviewPage
                  onNavigate={(next) => {
                    const normalized = next === "/incidents" ? "Incidents" : next;
                    setRoute(normalized as RouteKey);
                  }}
                  onSelectIncident={(id) => {
                    setSelectedIncidentId(id);
                    setRoute("Incidents");
                  }}
                />
              )}
              {route === "Endpoints" && <EndpointsPage />}
              {route === "Incidents" && (
                <IncidentsPage
                  selectedIncidentId={selectedIncidentId}
                  onSelectIncident={setSelectedIncidentId}
                  onOpenWorkspace={(invId) => {
                    if (invId) setSelectedInvestigationId(invId);
                    setRoute("Agent Activity");
                  }}
                  onOpenApprovals={(apprId) => {
                    if (apprId) setSelectedApprovalId(apprId);
                    setRoute("Approvals");
                  }}
                  onOpenDemo={(incId) => {
                    setSelectedIncidentId(incId);
                    setRoute("Guided Demo");
                  }}
                />
              )}
              {route === "Approvals" && (
                <ApprovalsPage
                  selectedApprovalId={selectedApprovalId}
                  onOpenIncident={(incId) => {
                    setSelectedIncidentId(incId);
                    setRoute("Incidents");
                  }}
                  onOpenSnapshot={(snapId) => {
                    setSelectedSnapshotId(snapId);
                    setRoute("Backup and Recovery");
                  }}
                  onOpenAwareness={(incId) => {
                    setSelectedIncidentId(incId);
                    setRoute("Awareness Studio");
                  }}
                  onOpenReports={() => setRoute("Reports")}
                />
              )}
              {route === "Backup and Recovery" && (
                <BackupsPage
                  selectedSnapshotId={selectedSnapshotId}
                  onOpenIncidents={() => setRoute("Incidents")}
                  onOpenDemo={() => setRoute("Guided Demo")}
                />
              )}
              {route === "Awareness Studio" && (
                <AwarenessStudioPage
                  selectedIncidentId={selectedIncidentId}
                  onOpenApprovals={() => setRoute("Approvals")}
                />
              )}
              {route === "Agent Activity" && (
                <AgentWorkspacePage
                  selectedInvestigationId={selectedInvestigationId}
                  onSelectInvestigation={setSelectedInvestigationId}
                  onOpenApprovals={() => setRoute("Approvals")}
                  onOpenIncident={(incId) => {
                    setSelectedIncidentId(incId);
                    setRoute("Incidents");
                  }}
                  onOpenAwareness={(incId) => {
                    setSelectedIncidentId(incId);
                    setRoute("Awareness Studio");
                  }}
                />
              )}
              {route === "Reports" && <ReportsAuditPage initialTab="reports" />}
              {route === "Audit Log" && <ReportsAuditPage initialTab="audit" />}
              {route === "Settings" && <SettingsLabPage />}
            </RouteErrorBoundary>
          )}
        </main>
      </div>
    </div>
  );
}

export function App() {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            retry: 1,
            refetchOnWindowFocus: false,
          },
        },
      }),
  );

  return (
    <QueryClientProvider client={queryClient}>
      <CyberSentinelShell />
    </QueryClientProvider>
  );
}

export default App;

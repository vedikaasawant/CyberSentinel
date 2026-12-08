import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../lib/api";
import type { OverviewPayload } from "../lib/types";
import {
  EmptyNotice,
  ErrorNotice,
  MetricTile,
  ModeBadge,
  Panel,
  PillarIcon,
  SeverityBadge,
  StatusBadge,
  formatUtc,
} from "../components/UiPrimitives";

const SEV_COLORS: Record<string, string> = {
  critical: "#a61b1b",
  high: "#b54708",
  medium: "#946200",
  low: "#1f6f8b",
  info: "#5b6675",
};

export function OverviewPage({
  onNavigate,
  onSelectIncident,
}: {
  onNavigate: (route: string) => void;
  onSelectIncident: (id: string) => void;
}) {
  const { data, isLoading, error } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewPayload>("/api/v1/overview"),
    refetchInterval: 8000,
  });

  if (isLoading) {
    return <div className="text-[13px] text-[var(--cs-text-muted)]">Loading operational overview...</div>;
  }
  if (error || !data) {
    return <ErrorNotice message={error instanceof Error ? error.message : "Failed to load overview."} />;
  }

  const endpoints = data.endpoints ?? {
    total: 0,
    online: 0,
    last_heartbeat_age_s: null,
    primary_status: "inactive",
  };
  const incidentsSummary = data.incidents ?? {
    active_total: 0,
    critical_high: 0,
    open_by_severity: {},
    all_by_severity: {},
  };
  const agent = data.agent ?? {
    analysis_mode: "auto",
    provider: "gemini",
    model: "—",
    configured: false,
    circuit_state: "closed",
    tokens_today: 0,
    budget_today: 0,
  };
  const recentIncidents = Array.isArray(data.recent_incidents) ? data.recent_incidents : [];
  const recentDetections = Array.isArray(data.recent_detections) ? data.recent_detections : [];
  const recentActivity = Array.isArray(data.recent_activity) ? data.recent_activity : [];

  const sevRows = Object.entries(incidentsSummary.all_by_severity ?? {}).map(([name, count]) => ({
    name: name.toUpperCase(),
    key: name,
    count: Number(count ?? 0),
  }));
  const hasAnyIncidents = sevRows.some((r) => r.count > 0);
  const lastSnap = data.backup?.last_snapshot ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[18px] font-semibold text-[var(--cs-text)] m-0">
            Security Operations Overview
          </h1>
          <p className="text-[12px] text-[var(--cs-text-muted)] m-0">
            Live local-first posture across endpoint monitoring, AI investigation, verified backup, and human-gated recovery.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ModeBadge mode={agent.analysis_mode} />
          <span className="text-[12px] text-[var(--cs-text-muted)] font-mono-tabular">
            Model: {agent.model || "—"}
          </span>
          <button
            type="button"
            onClick={() => onNavigate("Guided Demo")}
            className="px-3 py-1 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium hover:opacity-95"
          >
            Open Guided Demo →
          </button>
        </div>
      </div>

      {/* 4-Pillar Lifecycle Strip */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        {[
          {
            step: "1. Detect",
            route: "Endpoints",
            desc: "User-mode watchdog & rules R1–R8",
            state: endpoints.online > 0 ? ("ok" as const) : ("idle" as const),
            meta: `${endpoints.online}/${endpoints.total} endpoints online`,
          },
          {
            step: "2. Investigate",
            route: "Agent Activity",
            desc: "Bounded Pydantic AI + deterministic policy",
            state: agent.configured ? ("active" as const) : ("idle" as const),
            meta: `${(agent.tokens_today ?? 0).toLocaleString()} / ${(agent.budget_today ?? 0).toLocaleString()} daily tokens`,
          },
          {
            step: "3. Educate",
            route: "Awareness Studio",
            desc: "Incident-bound fact-only awareness posters",
            state: "ok" as const,
            meta: "Safety-scanned SVG & print PDF",
          },
          {
            step: "4. Recover",
            route: "Approvals",
            desc: "Human approval + plan_hash + SHA-256 verify",
            state: data.recovery?.status === "verified" ? ("ok" as const) : ("idle" as const),
            meta: data.recovery ? `Last RTO: ${data.recovery.rto_s ?? "—"}s` : "No restoration executed yet",
          },
        ].map((p) => (
          <button
            key={p.step}
            type="button"
            onClick={() => onNavigate(p.route)}
            className="text-left bg-[var(--cs-surface)] border border-[var(--cs-border)] hover:border-[var(--cs-accent)] rounded-[4px] px-3.5 py-2.5 flex items-start gap-2.5 transition-colors"
          >
            <div className="mt-0.5">
              <PillarIcon state={p.state} />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold text-[var(--cs-text)]">{p.step}</div>
              <div className="text-[11px] text-[var(--cs-text-muted)]">{p.desc}</div>
              <div className="text-[11px] font-mono-tabular text-[var(--cs-accent)] mt-0.5 truncate">
                {p.meta}
              </div>
            </div>
          </button>
        ))}
      </div>

      {/* Top KPI Tiles */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        <MetricTile
          label="Endpoints"
          value={`${endpoints.online} / ${endpoints.total}`}
          sub={
            endpoints.last_heartbeat_age_s !== null && endpoints.last_heartbeat_age_s !== undefined
              ? `Last heartbeat ${endpoints.last_heartbeat_age_s}s ago`
              : "No heartbeat recorded"
          }
          tone={endpoints.online > 0 ? "ok" : "neutral"}
        />
        <MetricTile
          label="Active Incidents"
          value={incidentsSummary.active_total}
          sub="Open triage backlog"
          tone={incidentsSummary.active_total > 0 ? "warn" : "ok"}
        />
        <MetricTile
          label="Critical / High"
          value={incidentsSummary.critical_high}
          sub="Unresolved severe alerts"
          tone={incidentsSummary.critical_high > 0 ? "danger" : "neutral"}
        />
        <MetricTile
          label="Pending Approvals"
          value={data.pending_approvals ?? 0}
          sub="Human authorization gate"
          tone={(data.pending_approvals ?? 0) > 0 ? "accent" : "neutral"}
        />
        <MetricTile
          label="Latest Backup"
          value={lastSnap ? (lastSnap.integrity_status || "unverified").replace(/_/g, " ") : "—"}
          sub={lastSnap ? `${lastSnap.file_count ?? 0} files covered` : "No snapshots yet"}
          tone={lastSnap?.integrity_status === "full_ok" ? "ok" : "neutral"}
        />
        <MetricTile
          label="Recovery Status"
          value={data.recovery ? data.recovery.status : "—"}
          sub={data.recovery?.rto_s !== null && data.recovery?.rto_s !== undefined ? `RTO ${data.recovery.rto_s}s` : "Awaiting recovery"}
          tone={data.recovery?.status === "verified" ? "ok" : "neutral"}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <Panel
            title="Recent Incidents"
            right={
              <button
                type="button"
                onClick={() => onNavigate("Incidents")}
                className="text-[12px] text-[var(--cs-accent)] hover:underline cursor-pointer bg-transparent border-0"
              >
                View all
              </button>
            }
          >
            {recentIncidents.length === 0 ? (
              <EmptyNotice message="No incidents detected yet. Connect the endpoint collector or run an authorized lab simulation." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-[13px]">
                  <thead>
                    <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                      <th className="py-2 pr-3 font-medium">Incident</th>
                      <th className="py-2 pr-3 font-medium">Severity</th>
                      <th className="py-2 pr-3 font-medium">Status</th>
                      <th className="py-2 pr-3 font-medium">Mode</th>
                      <th className="py-2 font-medium">Detected</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentIncidents.map((inc) => (
                      <tr
                        key={inc.id}
                        onClick={() => {
                          onSelectIncident(inc.id);
                          onNavigate("Incidents");
                        }}
                        className="border-b border-[var(--cs-border)] last:border-b-0 hover:bg-[#f8fafc] cursor-pointer"
                      >
                        <td className="py-2 pr-3 font-medium text-[var(--cs-accent)]">{inc.title}</td>
                        <td className="py-2 pr-3">
                          <SeverityBadge severity={inc.severity} />
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge status={inc.status} />
                        </td>
                        <td className="py-2 pr-3">
                          <ModeBadge mode={inc.analysis_mode} />
                        </td>
                        <td className="py-2 text-[12px] font-mono-tabular text-[var(--cs-text-muted)]">
                          {formatUtc(inc.detected_at)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>

        <Panel title="Incident Severity Distribution">
          {!hasAnyIncidents ? (
            <EmptyNotice message="Distribution chart appears once real incidents exist in SQLite." />
          ) : (
            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sevRows} margin={{ top: 10, right: 12, left: -20, bottom: 0 }}>
                  <XAxis dataKey="name" tick={{ fontSize: 11, fill: "#5b6675" }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#5b6675" }} />
                  <Tooltip />
                  <Bar dataKey="count" radius={[3, 3, 0, 0]}>
                    {sevRows.map((entry) => (
                      <Cell key={entry.key} fill={SEV_COLORS[entry.key] || "#1f4e79"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Panel title="Recent Detection Events">
          {recentDetections.length === 0 ? (
            <EmptyNotice message="No deterministic rules have triggered yet." />
          ) : (
            <ul className="divide-y divide-[var(--cs-border)] text-[12px] m-0 p-0 list-none">
              {recentDetections.map((d) => (
                <li key={d.id} className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <span className="font-mono-tabular font-semibold text-[var(--cs-text)] mr-2">
                      {d.rule_id}
                    </span>
                    <span className="text-[var(--cs-text)]">{d.summary}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge severity={d.severity} />
                    <span className="font-mono-tabular text-[var(--cs-text-muted)]">
                      {formatUtc(d.ts)}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Recent Audit Activity">
          {recentActivity.length === 0 ? (
            <EmptyNotice message="No audit entries recorded yet." />
          ) : (
            <ul className="divide-y divide-[var(--cs-border)] text-[12px] m-0 p-0 list-none">
              {recentActivity.map((a) => (
                <li key={a.id} className="py-2 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <span className="font-mono-tabular font-medium text-[var(--cs-text)]">
                      {a.action}
                    </span>
                    <span className="text-[var(--cs-text-muted)] ml-2">by {a.actor}</span>
                  </div>
                  <span className="font-mono-tabular text-[var(--cs-text-muted)] shrink-0">
                    {formatUtc(a.ts)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}

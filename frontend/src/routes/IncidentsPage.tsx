import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Compass, Cpu, Search, ShieldAlert } from "lucide-react";
import { apiFetch } from "../lib/api";
import type { IncidentSummary } from "../lib/types";
import {
  EmptyNotice,
  ErrorNotice,
  ModeBadge,
  Panel,
  SeverityBadge,
  StatusBadge,
  UntrustedText,
  formatApprovalExpiry,
  formatUtc,
  shortHex,
} from "../components/UiPrimitives";

export function IncidentsPage({
  selectedIncidentId,
  onSelectIncident,
  onOpenWorkspace,
  onOpenApprovals,
  onOpenDemo,
}: {
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  onOpenWorkspace: (investigationId?: string) => void;
  onOpenApprovals: (approvalId?: string) => void;
  onOpenDemo?: (incidentId: string) => void;
}) {
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [detailTab, setDetailTab] = useState<"timeline" | "files" | "evidence">("timeline");

  const listQ = useQuery({
    queryKey: ["incidents", sevFilter, statusFilter],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "100" });
      if (sevFilter) qs.set("severity", sevFilter);
      if (statusFilter) qs.set("status", statusFilter);
      return apiFetch<{ items: IncidentSummary[] }>(`/api/v1/incidents?${qs.toString()}`);
    },
    refetchInterval: 5000,
  });

  const filtered = (listQ.data?.items || []).filter((i) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      i.title.toLowerCase().includes(q) ||
      i.category.toLowerCase().includes(q) ||
      i.id.toLowerCase().includes(q)
    );
  });
  const activeId = selectedIncidentId || filtered[0]?.id || "";

  const detailQ = useQuery({
    queryKey: ["incident-detail", activeId],
    enabled: Boolean(activeId),
    refetchInterval: 4000,
    queryFn: () =>
      apiFetch<{
        incident: IncidentSummary;
        detections: Array<{
          id: string;
          rule_id: string;
          ts: string;
          severity: string;
          summary: string;
        }>;
        assessment: {
          classification?: string;
          confidence?: string;
          rationale_untrusted?: string;
          evidence_ids?: string[];
        } | null;
        current_investigation: {
          id: string;
          mode: string;
          status: string;
          steps_used: number;
          tokens_in: number;
          tokens_out: number;
        } | null;
        recommendation_summary: {
          id: string;
          status: string;
          overall_confidence: string;
          plan_hash: string;
          rpo_estimate_s: number | null;
        } | null;
        latest_approval?: {
          id: string;
          kind: string;
          status: string;
          expires_at: string;
          created_at: string;
        } | null;
      }>(`/api/v1/incidents/${activeId}`),
  });

  const timelineQ = useQuery({
    queryKey: ["incident-timeline", activeId],
    enabled: Boolean(activeId) && detailTab === "timeline",
    queryFn: () =>
      apiFetch<{
        items: Array<{ ts: string; kind: string; ref_id: string; summary_untrusted: string }>;
      }>(`/api/v1/incidents/${activeId}/timeline?limit=150`),
  });

  const filesQ = useQuery({
    queryKey: ["incident-files", activeId],
    enabled: Boolean(activeId) && detailTab === "files",
    queryFn: () =>
      apiFetch<{
        items: Array<{
          file_id: string | null;
          rel_path_untrusted: string;
          change_type: string;
          classification: string;
          entropy_before: number | null;
          entropy_after: number | null;
          tainted: boolean;
        }>;
      }>(`/api/v1/incidents/${activeId}/affected-files?limit=150`),
  });

  const evidenceQ = useQuery({
    queryKey: ["incident-evidence", activeId],
    enabled: Boolean(activeId) && detailTab === "evidence",
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: string;
          kind: string;
          source: string;
          content: Record<string, unknown>;
          tainted: boolean;
          created_at: string;
        }>;
      }>(`/api/v1/incidents/${activeId}/evidence`),
  });

  const reinvestigateMut = useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: "agent" | "baseline" }) =>
      apiFetch(`/api/v1/incidents/${id}/reinvestigate`, {
        method: "POST",
        body: JSON.stringify({ mode }),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["incident-detail", activeId] });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  const closeMut = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: "closed_benign" | "needs_human" }) =>
      apiFetch(`/api/v1/incidents/${id}/close`, {
        method: "POST",
        body: JSON.stringify({ reason, note: "Closed via operator console review." }),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["incident-detail", activeId] });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[18px] font-semibold m-0">Incident Management</h1>
          <p className="text-[12px] text-[var(--cs-text-muted)] m-0">
            Correlated endpoint security incidents, immutable chronological timelines, affected files, and investigation triggers.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-[var(--cs-text-muted)] absolute left-2.5 top-2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter incidents..."
              className="pl-8 pr-3 py-1 text-[12px] bg-white border border-[var(--cs-border)] rounded-[4px]"
            />
          </div>
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="px-2 py-1 text-[12px] bg-white border border-[var(--cs-border)] rounded-[4px]"
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2 py-1 text-[12px] bg-white border border-[var(--cs-border)] rounded-[4px]"
          >
            <option value="">All statuses</option>
            <option value="awaiting_approval">Awaiting Approval</option>
            <option value="investigating">Investigating</option>
            <option value="needs_human">Needs Human</option>
            <option value="resolved">Resolved</option>
            <option value="closed_benign">Closed Benign</option>
          </select>
        </div>
      </div>

      {listQ.error ? <ErrorNotice message={(listQ.error as Error).message} /> : null}
      {reinvestigateMut.error ? (
        <ErrorNotice message={(reinvestigateMut.error as Error).message} />
      ) : null}
      {closeMut.error ? <ErrorNotice message={(closeMut.error as Error).message} /> : null}

      <Panel title={`Incidents (${filtered.length})`}>
        {filtered.length === 0 ? (
          <EmptyNotice message="No incidents match the current filters." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                  <th className="py-2 pr-3">Title</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Mode</th>
                  <th className="py-2">Detected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => onSelectIncident(inc.id)}
                    className={`border-b border-[var(--cs-border)] last:border-b-0 cursor-pointer ${
                      inc.id === activeId ? "bg-[#eef3f8]" : "hover:bg-[#f8fafc]"
                    }`}
                  >
                    <td className="py-2 pr-3 font-medium">{inc.title}</td>
                    <td className="py-2 pr-3 text-[12px]">{inc.category}</td>
                    <td className="py-2 pr-3">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="py-2 pr-3">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="py-2 pr-3">
                      <ModeBadge mode={inc.analysis_mode} />
                    </td>
                    <td className="py-2 font-mono-tabular text-[12px] text-[var(--cs-text-muted)]">
                      {formatUtc(inc.detected_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {detailQ.data ? (
        <Panel
          title={`Incident Detail — ${detailQ.data.incident.title}`}
          right={
            <div className="flex flex-wrap gap-1.5">
              {onOpenDemo ? (
                <button
                  type="button"
                  onClick={() => onOpenDemo(detailQ.data.incident.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[12px] bg-[#eef4fb] text-[var(--cs-accent)] border border-[#cfe0f5] rounded-[4px] cursor-pointer font-medium"
                >
                  <Compass className="w-3.5 h-3.5" />
                  Open in Guided Demo
                </button>
              ) : null}
              {detailQ.data.current_investigation ? (
                <button
                  type="button"
                  onClick={() => onOpenWorkspace(detailQ.data?.current_investigation?.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-[12px] bg-[#e6eff7] text-[#1f4e79] border border-[#bdd2e6] rounded-[4px] cursor-pointer"
                >
                  <Bot className="w-3.5 h-3.5" />
                  Inspect AI Run
                </button>
              ) : null}
              {detailQ.data.latest_approval || detailQ.data.recommendation_summary ? (
                <button
                  type="button"
                  onClick={() => onOpenApprovals(detailQ.data?.latest_approval?.id)}
                  className="px-2.5 py-1 text-[12px] bg-[var(--cs-accent)] text-white border-0 rounded-[4px] cursor-pointer"
                >
                  {detailQ.data.latest_approval?.status === "pending"
                    ? "Review Pending Approval →"
                    : "View Approval Record"}
                </button>
              ) : null}
              <button
                type="button"
                disabled={
                  reinvestigateMut.isPending ||
                  detailQ.data.incident.status === "resolved" ||
                  detailQ.data.incident.status === "closed_benign" ||
                  detailQ.data.current_investigation?.status === "running"
                }
                title={
                  detailQ.data.incident.status === "resolved" ||
                  detailQ.data.incident.status === "closed_benign"
                    ? "Terminal incidents cannot be re-investigated."
                    : detailQ.data.current_investigation?.status === "running"
                      ? "An investigation is currently running."
                      : "Run bounded Gemini AI investigation"
                }
                onClick={() =>
                  reinvestigateMut.mutate({ id: detailQ.data.incident.id, mode: "agent" })
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[12px] bg-white text-[var(--cs-text)] border border-[var(--cs-border)] rounded-[4px] cursor-pointer disabled:opacity-45"
              >
                <Bot className="w-3.5 h-3.5" />
                Re-run Agent
              </button>
              <button
                type="button"
                disabled={
                  reinvestigateMut.isPending ||
                  detailQ.data.incident.status === "resolved" ||
                  detailQ.data.incident.status === "closed_benign" ||
                  detailQ.data.current_investigation?.status === "running"
                }
                onClick={() =>
                  reinvestigateMut.mutate({ id: detailQ.data.incident.id, mode: "baseline" })
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 text-[12px] bg-white text-[var(--cs-text)] border border-[var(--cs-border)] rounded-[4px] cursor-pointer disabled:opacity-45"
              >
                <Cpu className="w-3.5 h-3.5" />
                Run Baseline
              </button>
              {detailQ.data.incident.status !== "resolved" &&
              detailQ.data.incident.status !== "closed_benign" ? (
                <button
                  type="button"
                  onClick={() =>
                    closeMut.mutate({ id: detailQ.data.incident.id, reason: "closed_benign" })
                  }
                  className="px-2.5 py-1 text-[12px] bg-white text-[#5b6675] border border-[var(--cs-border)] rounded-[4px] cursor-pointer"
                >
                  Mark Benign
                </button>
              ) : null}
            </div>
          }
        >
          <div className="space-y-4">
            {detailQ.data.incident.status === "needs_human" && (
              <div className="p-3 bg-[#fbf3dc] border border-[#e7d49c] rounded-[4px] text-[12px] flex items-start gap-2 text-[#5c3d00]">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[#946200]" />
                <div>
                  <span className="font-semibold">Human triage required: </span>
                  {detailQ.data.latest_approval?.status === "expired"
                    ? `The previous restore approval expired (${formatApprovalExpiry(detailQ.data.latest_approval.expires_at).label}). Click "Re-run Agent" or "Run Baseline" above to generate a fresh pending recovery recommendation.`
                    : "Automated triage did not leave a pending restore approval. Verify a pre-incident backup snapshot in Backup and Recovery and click Re-run Agent to generate a fresh plan."}
                </div>
              </div>
            )}
            {detailQ.data.latest_approval?.status === "pending" && (
              <div className="p-3 bg-[#e6eff7] border border-[#bdd2e6] rounded-[4px] text-[12px] flex flex-wrap items-center justify-between gap-2 text-[#1f4e79]">
                <span>
                  A recovery plan is ready for human authorization (
                  {formatApprovalExpiry(detailQ.data.latest_approval.expires_at).label}).
                </span>
                <button
                  type="button"
                  onClick={() => onOpenApprovals(detailQ.data?.latest_approval?.id)}
                  className="px-2.5 py-1 bg-[var(--cs-accent)] text-white rounded-[4px] text-[12px] font-medium"
                >
                  Review & Approve Recovery →
                </button>
              </div>
            )}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-[12px]">
              <div>
                <div className="text-[var(--cs-text-muted)]">Incident ID</div>
                <div className="font-mono-tabular">{detailQ.data.incident.id}</div>
              </div>
              <div>
                <div className="text-[var(--cs-text-muted)]">Triggered Rules</div>
                <div className="font-mono-tabular font-semibold">
                  {Array.from(new Set(detailQ.data.detections.map((d) => d.rule_id))).join(", ") || "—"}
                </div>
              </div>
              <div>
                <div className="text-[var(--cs-text-muted)]">Status / Confidence</div>
                <div className="flex items-center gap-1.5 mt-0.5">
                  <StatusBadge status={detailQ.data.incident.status} />
                  <span>{detailQ.data.incident.confidence || "—"}</span>
                </div>
              </div>
              <div>
                <div className="text-[var(--cs-text-muted)]">First Suspicious Event</div>
                <div className="font-mono-tabular">
                  {formatUtc(detailQ.data.incident.first_suspicious_at)}
                </div>
              </div>
              <div>
                <div className="text-[var(--cs-text-muted)]">Recommendation Plan</div>
                <div className="font-mono-tabular">
                  {detailQ.data.recommendation_summary
                    ? `${detailQ.data.recommendation_summary.overall_confidence} (${shortHex(detailQ.data.recommendation_summary.plan_hash, 10)})`
                    : "None"}
                </div>
              </div>
            </div>

            {detailQ.data.assessment?.rationale_untrusted ? (
              <div className="p-3 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] text-[12px]">
                <div className="font-semibold text-[var(--cs-text-muted)] uppercase text-[11px] mb-1">
                  Assessment Summary (Unverified Model/Rule Rationale)
                </div>
                <div>{detailQ.data.assessment.rationale_untrusted}</div>
              </div>
            ) : null}

            <div className="flex gap-1 border-b border-[var(--cs-border)] pb-2">
              {(
                [
                  ["timeline", "Chronological Timeline"],
                  ["files", "Affected Files"],
                  ["evidence", "Collected Evidence"],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setDetailTab(k)}
                  className={`px-3 py-1 text-[12px] rounded-[4px] border cursor-pointer ${
                    detailTab === k
                      ? "bg-[var(--cs-accent)] text-white border-[var(--cs-accent)]"
                      : "bg-white text-[var(--cs-text-muted)] border-[var(--cs-border)]"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>

            {detailTab === "timeline" && (
              <ul className="divide-y divide-[var(--cs-border)] text-[12px] m-0 p-0 list-none max-h-[340px] overflow-y-auto">
                {(timelineQ.data?.items || []).map((t, idx) => (
                  <li key={`${t.ref_id}-${idx}`} className="py-2 flex items-start justify-between gap-3">
                    <div>
                      <span className="font-mono-tabular font-semibold text-[var(--cs-accent)] mr-2">
                        {t.kind}
                      </span>
                      <UntrustedText text={t.summary_untrusted} />
                    </div>
                    <span className="font-mono-tabular text-[var(--cs-text-muted)] shrink-0">
                      {formatUtc(t.ts)}
                    </span>
                  </li>
                ))}
              </ul>
            )}

            {detailTab === "files" && (
              <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                      <th className="py-1.5 pr-3">Target Path (Untrusted)</th>
                      <th className="py-1.5 pr-3">Classification</th>
                      <th className="py-1.5 pr-3">Change</th>
                      <th className="py-1.5">Entropy (Before -&gt; After)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(filesQ.data?.items || []).map((f, idx) => (
                      <tr key={`${f.file_id || idx}`} className="border-b border-[var(--cs-border)]">
                        <td className="py-1.5 pr-3">
                          <UntrustedText text={f.rel_path_untrusted} tainted={f.tainted} />
                        </td>
                        <td className="py-1.5 pr-3">
                          <StatusBadge status={f.classification} />
                        </td>
                        <td className="py-1.5 pr-3 font-mono-tabular">{f.change_type}</td>
                        <td className="py-1.5 font-mono-tabular">
                          {f.entropy_before !== null ? f.entropy_before.toFixed(2) : "—"} -&gt;{" "}
                          {f.entropy_after !== null ? f.entropy_after.toFixed(2) : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {detailTab === "evidence" && (
              <div className="space-y-2 max-h-[340px] overflow-y-auto">
                {(evidenceQ.data?.items || []).map((ev) => (
                  <div
                    key={ev.id}
                    className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded-[4px] text-[12px]"
                  >
                    <div className="flex items-center justify-between mb-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono-tabular font-semibold">{ev.kind}</span>
                        <StatusBadge status={ev.source} />
                        {ev.tainted ? <SeverityBadge severity="critical" /> : null}
                      </div>
                      <span className="font-mono-tabular text-[var(--cs-text-muted)]">{ev.id}</span>
                    </div>
                    <pre className="m-0 text-[11px] font-mono-tabular whitespace-pre-wrap text-[var(--cs-text-muted)]">
                      {JSON.stringify(ev.content, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>
      ) : null}
    </div>
  );
}

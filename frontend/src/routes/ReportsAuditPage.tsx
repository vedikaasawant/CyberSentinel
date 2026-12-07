import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, FileText, Printer, ShieldCheck } from "lucide-react";

import { apiFetch, downloadAuthorizedBlob } from "../lib/api";
import {
  EmptyNotice,
  ErrorNotice,
  Panel,
  SeverityBadge,
  StatusBadge,
  formatUtc,
  shortHex,
} from "../components/UiPrimitives";

interface ReportSummary {
  id: string;
  incident_id: string;
  version: number;
  status: string;
  generated_by: string;
  facts_sha256: string;
  created_at: string;
  incident_title: string;
  category: string;
  severity: string;
}

interface ReportDetail {
  id: string;
  incident_id: string;
  version: number;
  status: string;
  generated_by: string;
  facts: Record<string, unknown>;
  facts_sha256: string;
  narrative_md: string;
  created_at: string;
}

interface AuditEntry {
  id: number;
  ts: string;
  actor: string;
  actor_type: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

interface AuditVerifyResult {
  ok: boolean;
  checked: number;
  first_bad_id: number | null;
  reason: string | null;
  tamper_model: string;
}

export function ReportsAuditPage({ initialTab = "reports" }: { initialTab?: "reports" | "audit" }) {
  const [tab, setTab] = useState<"reports" | "audit">(initialTab);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [actorFilter, setActorFilter] = useState<string>("");
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const reportsQuery = useQuery({
    queryKey: ["reports-all"],
    queryFn: () => apiFetch<{ items: ReportSummary[]; total: number }>("/api/v1/reports?limit=50"),
  });

  const reports = reportsQuery.data?.items ?? [];
  useEffect(() => {
    if (!selectedReportId && reports.length > 0) {
      setSelectedReportId(reports[0].id);
    }
  }, [reports, selectedReportId]);

  const reportDetailQuery = useQuery({
    queryKey: ["report-detail", selectedReportId],
    queryFn: () => apiFetch<ReportDetail>(`/api/v1/reports/${selectedReportId}`),
    enabled: Boolean(selectedReportId) && tab === "reports",
  });

  const auditPath = actorFilter
    ? `/api/v1/audit?limit=100&actor_type=${encodeURIComponent(actorFilter)}`
    : "/api/v1/audit?limit=100";

  const auditQuery = useQuery({
    queryKey: ["audit-log", actorFilter],
    queryFn: () => apiFetch<{ items: AuditEntry[]; next_cursor: string | null }>(auditPath),
    enabled: tab === "audit",
  });

  async function runAuditVerify() {
    setVerifying(true);
    try {
      const res = await apiFetch<AuditVerifyResult>("/api/v1/audit/verify");
      setVerifyResult(res);
      await auditQuery.refetch();
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 border-b border-[var(--cs-border)] pb-3">
        <button
          type="button"
          onClick={() => setTab("reports")}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] rounded-[4px] border ${
            tab === "reports"
              ? "border-[var(--cs-accent)] bg-[#eef4fb] text-[var(--cs-accent)] font-medium"
              : "border-[var(--cs-border)] bg-white text-[var(--cs-text-muted)]"
          }`}
        >
          <FileText className="w-4 h-4" />
          Incident Reports ({reports.length})
        </button>
        <button
          type="button"
          onClick={() => setTab("audit")}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] rounded-[4px] border ${
            tab === "audit"
              ? "border-[var(--cs-accent)] bg-[#eef4fb] text-[var(--cs-accent)] font-medium"
              : "border-[var(--cs-border)] bg-white text-[var(--cs-text-muted)]"
          }`}
        >
          <ShieldCheck className="w-4 h-4" />
          Tamper-Evident Audit Chain
        </button>
      </div>

      {tab === "reports" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5">
            <Panel
              title="Persisted Incident Reports"
              subtitle="Deterministic DB-verified facts + SHA-256 provenance"
            >
              {reportsQuery.isError && (
                <div className="p-3">
                  <ErrorNotice
                    message={
                      reportsQuery.error instanceof Error
                        ? reportsQuery.error.message
                        : "Failed to load reports."
                    }
                  />
                </div>
              )}
              {reports.length === 0 ? (
                <EmptyNotice message="No reports generated yet. Run or complete an investigation first." />
              ) : (
                <div className="divide-y divide-[var(--cs-border)] max-h-[600px] overflow-y-auto">
                  {reports.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => setSelectedReportId(r.id)}
                      className={`w-full text-left px-4 py-3 transition-colors ${
                        selectedReportId === r.id ? "bg-[#eef4fb]" : "hover:bg-[#f9fafb]"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <SeverityBadge severity={r.severity} />
                        <span className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                          v{r.version} · {r.status}
                        </span>
                      </div>
                      <div className="text-[13px] font-medium mt-1">{r.incident_title}</div>
                      <div className="text-[11px] text-[var(--cs-text-muted)] mt-1 font-mono-tabular">
                        {shortHex(r.id, 14)} · {formatUtc(r.created_at)}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel
              title="Report Narrative & Verified Facts"
              subtitle={
                reportDetailQuery.data
                  ? `Facts SHA-256: ${shortHex(reportDetailQuery.data.facts_sha256, 20)}`
                  : ""
              }
              actions={
                reportDetailQuery.data && (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() =>
                        void downloadAuthorizedBlob(
                          `/api/v1/reports/${reportDetailQuery.data!.id}/export?format=md`,
                          `cybersentinel-report-${reportDetailQuery.data!.id}.md`,
                        )
                      }
                      className="inline-flex items-center gap-1 text-[12px] px-2.5 py-1 rounded border border-[var(--cs-border)] bg-white hover:bg-[#f6f7f9]"
                    >
                      <Download className="w-3.5 h-3.5" /> Markdown
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void downloadAuthorizedBlob(
                          `/api/v1/reports/${reportDetailQuery.data!.id}/export?format=html`,
                          `cybersentinel-report-${reportDetailQuery.data!.id}.html`,
                        )
                      }
                      className="inline-flex items-center gap-1 text-[12px] px-2.5 py-1 rounded border border-[var(--cs-border)] bg-white hover:bg-[#f6f7f9]"
                    >
                      <Printer className="w-3.5 h-3.5" /> Print HTML
                    </button>
                  </div>
                )
              }
            >
              {!reportDetailQuery.data ? (
                <EmptyNotice message="Select a report to view its verified narrative and cryptographic digest." />
              ) : (
                <div className="p-4 space-y-4">
                  <pre className="whitespace-pre-wrap text-[12px] leading-relaxed bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] p-4 max-h-[420px] overflow-y-auto font-sans">
                    {reportDetailQuery.data.narrative_md}
                  </pre>
                  <div>
                    <div className="text-[12px] font-semibold mb-1">
                      Structured Facts Digest ({reportDetailQuery.data.facts_sha256})
                    </div>
                    <pre className="text-[11px] font-mono-tabular bg-[var(--cs-untrusted-bg)] border border-[var(--cs-border)] rounded-[4px] p-3 max-h-[200px] overflow-y-auto">
                      {JSON.stringify(reportDetailQuery.data.facts, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {tab === "audit" && (
        <Panel
          title="Hash-Chained Audit Ledger"
          subtitle="SHA-256 sequential linkage across API, collector, backup, approval, and AI agent events"
          actions={
            <div className="flex items-center gap-2">
              <select
                aria-label="Filter by actor type"
                value={actorFilter}
                onChange={(e) => setActorFilter(e.target.value)}
                className="text-[12px] border border-[var(--cs-border)] rounded px-2 py-1 bg-white"
              >
                <option value="">All actor types</option>
                <option value="human">human</option>
                <option value="agent">agent</option>
                <option value="collector">collector</option>
                <option value="system">system</option>
              </select>
              <button
                type="button"
                disabled={verifying}
                onClick={() => void runAuditVerify()}
                className="inline-flex items-center gap-1.5 text-[12px] font-medium px-3 py-1 rounded bg-[var(--cs-accent)] text-white hover:opacity-95 disabled:opacity-50"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {verifying ? "Verifying..." : "Verify Hash Chain"}
              </button>
            </div>
          }
        >
          <div className="px-4 py-2 bg-[#f8fafc] border-b border-[var(--cs-border)] text-[12px] text-[var(--cs-text-muted)]">
            Integrity Property: This audit log is <strong>tamper-evident</strong> (modifications or
            deletions break the SHA-256 chain verification), not tamper-proof against an adversary
            holding direct local SQLite write access.
          </div>

          {verifyResult && (
            <div
              className={`mx-4 mt-3 px-3.5 py-2.5 rounded border text-[12px] ${
                verifyResult.ok
                  ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
                  : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
              }`}
            >
              Chain verification:{" "}
              <strong>{verifyResult.ok ? "VALID" : "TAMPERING DETECTED"}</strong> · Checked{" "}
              {verifyResult.checked} entries
              {verifyResult.first_bad_id !== null
                ? ` · First bad row ID: ${verifyResult.first_bad_id}`
                : ""}
              {verifyResult.reason ? ` (${verifyResult.reason})` : ""}
            </div>
          )}

          {(auditQuery.data?.items ?? []).length === 0 ? (
            <EmptyNotice message="No audit entries found." />
          ) : (
            <div className="overflow-x-auto max-h-[560px] overflow-y-auto mt-2">
              <table className="w-full text-left border-collapse text-[12px]">
                <thead className="sticky top-0 bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] text-[var(--cs-text-muted)]">
                  <tr>
                    <th className="py-2 px-3 font-medium">ID</th>
                    <th className="py-2 px-3 font-medium">UTC Time</th>
                    <th className="py-2 px-3 font-medium">Actor</th>
                    <th className="py-2 px-3 font-medium">Action</th>
                    <th className="py-2 px-3 font-medium">Target</th>
                    <th className="py-2 px-3 font-medium">Entry SHA-256</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--cs-border)]">
                  {auditQuery.data?.items.map((e) => (
                    <tr key={e.id} className="hover:bg-[#f9fafb]">
                      <td className="py-1.5 px-3 font-mono-tabular">{e.id}</td>
                      <td className="py-1.5 px-3 font-mono-tabular text-[var(--cs-text-muted)]">
                        {formatUtc(e.ts)}
                      </td>
                      <td className="py-1.5 px-3">
                        <StatusBadge value={e.actor_type} />{" "}
                        <span className="ml-1 font-mono-tabular">{e.actor}</span>
                      </td>
                      <td className="py-1.5 px-3 font-mono-tabular font-medium">{e.action}</td>
                      <td className="py-1.5 px-3 font-mono-tabular text-[var(--cs-text-muted)]">
                        {e.target_type || "—"}:{shortHex(e.target_id, 14)}
                      </td>
                      <td className="py-1.5 px-3 font-mono-tabular text-[var(--cs-text-muted)]">
                        {shortHex(e.entry_hash, 14)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}
    </div>
  );
}

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileCheck2, ShieldCheck, XCircle } from "lucide-react";

import { apiFetch } from "../lib/api";
import {
  EmptyNotice,
  ErrorNotice,
  Panel,
  SeverityBadge,
  StatusBadge,
  UntrustedText,
  formatUtc,
} from "../components/UiPrimitives";

interface ApprovalSummary {
  id: string;
  kind: "restore" | "publish_poster";
  incident_id: string;
  subject_id: string;
  status: string;
  restore_mode: string | null;
  plan_hash: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  consumed_at: string | null;
  created_at: string;
  incident_title: string;
  incident_severity: string;
  file_count: number;
}

interface ApprovalDetailPayload {
  approval: {
    id: string;
    kind: "restore" | "publish_poster";
    incident_id: string;
    subject_id: string;
    status: string;
    requested_by: string;
    restore_mode: string | null;
    plan_hash: string;
    plan_hash_valid: boolean;
    decided_by: string | null;
    decided_at: string | null;
    decision_reason: string | null;
    expires_at: string;
    consumed_at: string | null;
    created_at: string;
  };
  incident: {
    id: string;
    title: string;
    category: string;
    status: string;
    severity: string;
  };
  plan: Record<string, unknown>;
  recommendation: {
    id: string;
    status: string;
    overall_confidence: string;
    rationale_untrusted: string;
    uncertainties: string[];
    plan_hash: string;
    rpo_estimate_s: number | null;
  } | null;
  verdict_items: Array<{
    file_id: string;
    snapshot_id: string;
    verdict: string;
    score: number;
    signals: Record<string, unknown>;
    accepted_unverified: boolean;
    rel_path_untrusted: string;
    snapshot_completed_at: string | null;
    snapshot_integrity_status: string;
  }>;
  restoration: {
    id: string;
    status: string;
    preserved_rel_dir: string | null;
    rto_s: number | null;
    data_loss_window_s: number | null;
    started_at: string | null;
    finished_at: string | null;
    error: string | null;
  } | null;
}

interface RestorationDetailPayload {
  id: string;
  status: string;
  preserved_rel_dir: string | null;
  rto_s: number | null;
  data_loss_window_s: number | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  files: Array<{
    file_id: string;
    snapshot_id: string;
    target_rel_path: string;
    expected_sha256: string;
    actual_sha256: string | null;
    status: string;
    error: string | null;
  }>;
}

export function ApprovalsPage() {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [restoreMode, setRestoreMode] = useState<"in_place" | "side_by_side">("in_place");
  const [reason, setReason] = useState("Verified clean snapshot hashes and approved recovery.");
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const listQuery = useQuery({
    queryKey: ["approvals"],
    queryFn: () => apiFetch<{ items: ApprovalSummary[]; total: number }>("/api/v1/approvals?limit=50"),
    refetchInterval: 4000,
  });

  const items = listQuery.data?.items ?? [];
  useEffect(() => {
    if (!selectedId && items.length > 0) {
      const firstPending = items.find((a) => a.status === "pending");
      setSelectedId((firstPending ?? items[0]).id);
    }
  }, [items, selectedId]);

  const detailQuery = useQuery({
    queryKey: ["approval-detail", selectedId],
    queryFn: () => apiFetch<ApprovalDetailPayload>(`/api/v1/approvals/${selectedId}`),
    enabled: Boolean(selectedId),
    refetchInterval: (q) => {
      const data = q.state.data;
      if (data?.approval.status === "approved") return 1500;
      const rest = data?.restoration;
      if (rest && (rest.status === "queued" || rest.status === "running")) {
        return 1500;
      }
      return false;
    },
  });

  const restorationId = detailQuery.data?.restoration?.id ?? null;
  const restorationQuery = useQuery({
    queryKey: ["restoration-detail", restorationId],
    queryFn: () => apiFetch<RestorationDetailPayload>(`/api/v1/restorations/${restorationId}`),
    enabled: Boolean(restorationId),
    refetchInterval: (q) => {
      const st = q.state.data?.status;
      return st === "queued" || st === "running" ? 1500 : false;
    },
  });

  const decisionMutation = useMutation({
    mutationFn: async (decision: "approve" | "reject") => {
      const appr = detailQuery.data?.approval;
      if (!appr) throw new Error("No approval loaded.");
      const body: Record<string, unknown> = {
        decision,
        plan_hash: appr.plan_hash,
        reason: reason.trim() || `Operator ${decision} action.`,
      };
      if (appr.kind === "restore") {
        body.restore_mode = restoreMode;
      }
      return apiFetch<Record<string, unknown>>(`/api/v1/approvals/${appr.id}/decision`, {
        method: "POST",
        body: JSON.stringify(body),
      });
    },
    onSuccess: (_res, decision) => {
      setBanner({
        kind: "ok",
        text:
          decision === "approve"
            ? "Approval granted and execution job queued cleanly."
            : "Approval request rejected and recorded in tamper-evident audit log.",
      });
      void qc.invalidateQueries({ queryKey: ["approvals"] });
      void qc.invalidateQueries({ queryKey: ["approval-detail", selectedId] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
      void qc.invalidateQueries({ queryKey: ["posters"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Failed to submit approval decision.",
      });
    },
  });

  const detail = detailQuery.data;
  const appr = detail?.approval;
  const rest = restorationQuery.data;

  return (
    <div className="space-y-4">
      {banner && (
        <div
          className={`px-3.5 py-2.5 rounded-[4px] border text-[13px] flex items-center gap-2 ${
            banner.kind === "ok"
              ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
              : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{banner.text}</span>
        </div>
      )}

      {listQuery.isError && (
        <ErrorNotice
          message={
            listQuery.error instanceof Error ? listQuery.error.message : "Failed to load approvals."
          }
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5">
          <Panel
            title="Human Approval Queue"
            subtitle="Recovery and awareness publishing require cryptographic plan-hash confirmation"
          >
            {items.length === 0 ? (
              <EmptyNotice message="No approval requests created yet." />
            ) : (
              <div className="divide-y divide-[var(--cs-border)] max-h-[680px] overflow-y-auto">
                {items.map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => setSelectedId(a.id)}
                    className={`w-full text-left px-4 py-3 transition-colors ${
                      selectedId === a.id ? "bg-[#eef4fb]" : "hover:bg-[#f9fafb]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <StatusBadge value={a.status} />
                        <span className="text-[11px] font-mono-tabular uppercase bg-[#f0f4f8] border border-[var(--cs-border)] px-1.5 py-0.5 rounded">
                          {a.kind}
                        </span>
                      </div>
                      <SeverityBadge severity={a.incident_severity} />
                    </div>
                    <div className="text-[13px] font-medium mt-1.5 text-[var(--cs-text)]">
                      {a.incident_title}
                    </div>
                    <div className="text-[11px] text-[var(--cs-text-muted)] mt-1 flex items-center justify-between font-mono-tabular">
                      <span>{a.id.slice(0, 12)}</span>
                      <span>
                        {a.kind === "restore" ? `${a.file_count} files · ` : ""}
                        exp {formatUtc(a.expires_at)}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="lg:col-span-7 space-y-4">
          {!selectedId || !detail || !appr ? (
            <Panel title="Approval Review">
              <EmptyNotice message="Select an approval request to inspect its cryptographic plan and make a decision." />
            </Panel>
          ) : (
            <>
              <Panel
                title={`Approval ${appr.id.slice(0, 14)}`}
                subtitle={`${detail.incident.title} · Requested by ${appr.requested_by}`}
                actions={<StatusBadge value={appr.status} />}
              >
                <div className="p-4 space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
                    <div className="p-3 bg-[#f9fafb] border border-[var(--cs-border)] rounded-[4px]">
                      <div className="text-[var(--cs-text-muted)]">Plan Integrity Hash</div>
                      <div className="font-mono-tabular text-[11px] break-all mt-1">
                        {appr.plan_hash}
                      </div>
                      <div className="mt-1.5 flex items-center gap-1.5">
                        <ShieldCheck
                          className={`w-3.5 h-3.5 ${
                            appr.plan_hash_valid
                              ? "text-[var(--cs-sev-ok)]"
                              : "text-[var(--cs-sev-critical)]"
                          }`}
                        />
                        <span
                          className={
                            appr.plan_hash_valid
                              ? "text-[var(--cs-sev-ok)] font-medium"
                              : "text-[var(--cs-sev-critical)] font-medium"
                          }
                        >
                          {appr.plan_hash_valid
                            ? "Canonical SHA-256 hash matches database plan"
                            : "PLAN HASH MISMATCH — APPROVAL BLOCKED"}
                        </span>
                      </div>
                    </div>
                    <div className="p-3 bg-[#f9fafb] border border-[var(--cs-border)] rounded-[4px] space-y-1">
                      <div>
                        <span className="text-[var(--cs-text-muted)]">Kind:</span>{" "}
                        <span className="font-mono-tabular">{appr.kind}</span>
                      </div>
                      <div>
                        <span className="text-[var(--cs-text-muted)]">Expires:</span>{" "}
                        <span className="font-mono-tabular">{formatUtc(appr.expires_at)}</span>
                      </div>
                      <div>
                        <span className="text-[var(--cs-text-muted)]">Decided By:</span>{" "}
                        <span>{appr.decided_by ?? "Pending human review"}</span>
                      </div>
                      {appr.decision_reason && (
                        <div>
                          <span className="text-[var(--cs-text-muted)]">Reason:</span>{" "}
                          <span>{appr.decision_reason}</span>
                        </div>
                      )}
                    </div>
                  </div>

                  {detail.recommendation && (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-[12px]">
                        <span className="font-semibold">
                          AI Recovery Rationale (Untrusted Proposal Context)
                        </span>
                        <span className="font-mono-tabular text-[var(--cs-text-muted)]">
                          Confidence: {detail.recommendation.overall_confidence} · RPO est:{" "}
                          {detail.recommendation.rpo_estimate_s ?? "—"}s
                        </span>
                      </div>
                      <UntrustedText
                        text={detail.recommendation.rationale_untrusted}
                        label="ai-rationale (verify against snapshot hashes below)"
                      />
                    </div>
                  )}

                  {detail.verdict_items.length > 0 && (
                    <div>
                      <div className="text-[12px] font-semibold mb-2">
                        Verified Candidate File Plan ({detail.verdict_items.length} files)
                      </div>
                      <div className="overflow-x-auto max-h-[240px] overflow-y-auto border border-[var(--cs-border)] rounded-[4px]">
                        <table className="w-full text-left border-collapse text-[12px]">
                          <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] text-[var(--cs-text-muted)]">
                            <tr>
                              <th className="py-1.5 px-3 font-medium">File Path (Untrusted)</th>
                              <th className="py-1.5 px-2 font-medium">Verdict</th>
                              <th className="py-1.5 px-2 font-medium">Score</th>
                              <th className="py-1.5 px-2 font-medium">Snapshot</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--cs-border)]">
                            {detail.verdict_items.map((vi) => (
                              <tr key={`${vi.file_id}-${vi.snapshot_id}`}>
                                <td className="py-1.5 px-3 font-mono-tabular">
                                  {vi.rel_path_untrusted}
                                </td>
                                <td className="py-1.5 px-2">
                                  <StatusBadge value={vi.verdict} />
                                </td>
                                <td className="py-1.5 px-2 font-mono-tabular">
                                  {vi.score.toFixed(1)}
                                </td>
                                <td className="py-1.5 px-2">
                                  <StatusBadge value={vi.snapshot_integrity_status} />
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {appr.kind === "publish_poster" && (
                    <div className="p-3 bg-[#f9fafb] border border-[var(--cs-border)] rounded-[4px] text-[12px]">
                      <div className="font-semibold mb-1">Poster Publish Plan</div>
                      <div>Audience: {String(detail.plan.audience ?? "—")}</div>
                      <div>Headline: {String(detail.plan.headline ?? "—")}</div>
                    </div>
                  )}

                  {appr.status === "pending" && (
                    <div className="border-t border-[var(--cs-border)] pt-4 space-y-3">
                      {appr.kind === "restore" && (
                        <div className="flex flex-wrap items-center gap-3 text-[12px]">
                          <span className="font-medium">Restore Mode:</span>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name="restoreMode"
                              checked={restoreMode === "in_place"}
                              onChange={() => setRestoreMode("in_place")}
                            />
                            in_place (preserve damaged files + atomic swap)
                          </label>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name="restoreMode"
                              checked={restoreMode === "side_by_side"}
                              onChange={() => setRestoreMode("side_by_side")}
                            />
                            side_by_side
                          </label>
                        </div>
                      )}
                      <div>
                        <label
                          htmlFor="decision-reason"
                          className="block text-[12px] font-medium mb-1"
                        >
                          Operator Decision Reason
                        </label>
                        <input
                          id="decision-reason"
                          type="text"
                          value={reason}
                          onChange={(e) => setReason(e.target.value)}
                          className="w-full text-[13px] border border-[var(--cs-border)] rounded-[4px] px-3 py-1.5 bg-white"
                        />
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!appr.plan_hash_valid || decisionMutation.isPending}
                          onClick={() => decisionMutation.mutate("approve")}
                          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[4px] bg-[var(--cs-sev-ok)] text-white text-[13px] font-medium hover:opacity-95 disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-4 h-4" />
                          {decisionMutation.isPending ? "Submitting..." : "Approve & Execute"}
                        </button>
                        <button
                          type="button"
                          disabled={decisionMutation.isPending}
                          onClick={() => decisionMutation.mutate("reject")}
                          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[4px] border border-[var(--cs-sev-critical)] text-[var(--cs-sev-critical)] text-[13px] font-medium hover:bg-[var(--cs-sev-critical-bg)] disabled:opacity-50"
                        >
                          <XCircle className="w-4 h-4" />
                          Reject Proposal
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </Panel>

              {rest && (
                <Panel
                  title="Restoration Execution & SHA-256 Verification"
                  subtitle={`Job ${rest.id.slice(0, 14)}`}
                  actions={<StatusBadge value={rest.status} />}
                >
                  <div className="p-4 space-y-3">
                    <div className="grid grid-cols-3 gap-3 text-[12px]">
                      <div className="p-2.5 bg-[#f9fafb] border border-[var(--cs-border)] rounded">
                        <div className="text-[var(--cs-text-muted)]">Recovery Time (RTO)</div>
                        <div className="font-mono-tabular font-semibold text-[15px] mt-0.5">
                          {rest.rto_s !== null ? `${rest.rto_s.toFixed(3)}s` : "Running..."}
                        </div>
                      </div>
                      <div className="p-2.5 bg-[#f9fafb] border border-[var(--cs-border)] rounded">
                        <div className="text-[var(--cs-text-muted)]">Data Loss Window</div>
                        <div className="font-mono-tabular font-semibold text-[15px] mt-0.5">
                          {rest.data_loss_window_s !== null
                            ? `${rest.data_loss_window_s.toFixed(2)}s`
                            : "—"}
                        </div>
                      </div>
                      <div className="p-2.5 bg-[#f9fafb] border border-[var(--cs-border)] rounded">
                        <div className="text-[var(--cs-text-muted)]">Preserved Artifacts</div>
                        <div className="font-mono-tabular text-[11px] mt-1 truncate">
                          {rest.preserved_rel_dir ?? "—"}
                        </div>
                      </div>
                    </div>

                    <div className="overflow-x-auto max-h-[240px] overflow-y-auto border border-[var(--cs-border)] rounded-[4px]">
                      <table className="w-full text-left border-collapse text-[12px]">
                        <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] text-[var(--cs-text-muted)]">
                          <tr>
                            <th className="py-1.5 px-3 font-medium">Target Path</th>
                            <th className="py-1.5 px-2 font-medium">Status</th>
                            <th className="py-1.5 px-2 font-medium">SHA-256 Match</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--cs-border)]">
                          {rest.files.map((f) => {
                            const matched =
                              f.actual_sha256 && f.actual_sha256 === f.expected_sha256;
                            return (
                              <tr key={`${f.file_id}-${f.target_rel_path}`}>
                                <td className="py-1.5 px-3 font-mono-tabular">
                                  {f.target_rel_path}
                                </td>
                                <td className="py-1.5 px-2">
                                  <StatusBadge value={f.status} />
                                </td>
                                <td className="py-1.5 px-2 font-mono-tabular text-[11px]">
                                  {matched ? (
                                    <span className="inline-flex items-center gap-1 text-[var(--cs-sev-ok)]">
                                      <FileCheck2 className="w-3.5 h-3.5" />
                                      {f.actual_sha256?.slice(0, 12)}...
                                    </span>
                                  ) : (
                                    f.error ?? "pending"
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </Panel>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

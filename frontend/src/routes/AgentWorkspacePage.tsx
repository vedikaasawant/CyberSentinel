import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../lib/api";
import {
  EmptyNotice,
  ErrorNotice,
  MetricTile,
  ModeBadge,
  Panel,
  SeverityBadge,
  StatusBadge,
  UntrustedText,
  formatUtc,
} from "../components/UiPrimitives";

interface InvestigationRun {
  id: string;
  incident_id: string;
  incident_title: string;
  incident_category: string;
  incident_severity: string;
  mode: string;
  status: string;
  provider: string | null;
  model: string | null;
  steps_used: number;
  tokens_in: number;
  tokens_out: number;
  termination_reason: string | null;
  started_at: string;
  ended_at: string | null;
}

interface StepEntry {
  step: number;
  tool_name: string;
  args: Record<string, unknown>;
  policy_decision: string;
  policy_reason: string | null;
  status: string;
  error_code: string | null;
  result_summary: {
    ok: boolean;
    evidence_ids: string[];
    truncated: boolean;
    error: { code?: string; message?: string } | null;
  };
  duration_ms: number;
  thought_summary_untrusted: string;
  created_at: string;
}

export function AgentWorkspacePage({
  selectedInvestigationId,
  onSelectInvestigation,
  onOpenApprovals,
  onOpenIncident,
  onOpenAwareness,
}: {
  selectedInvestigationId: string;
  onSelectInvestigation: (id: string) => void;
  onOpenApprovals: () => void;
  onOpenIncident?: (incidentId: string) => void;
  onOpenAwareness?: (incidentId: string) => void;
}) {
  const [expandedStep, setExpandedStep] = useState<number | null>(null);

  const runsQ = useQuery({
    queryKey: ["investigations"],
    queryFn: () => apiFetch<{ items: InvestigationRun[] }>("/api/v1/investigations?limit=40"),
    refetchInterval: 3500,
  });

  const llmQ = useQuery({
    queryKey: ["llm-status"],
    queryFn: () =>
      apiFetch<{
        provider: string;
        model: string;
        configured: boolean;
        circuit: string;
        tokens_today: number;
        budget_today: number;
      }>("/api/v1/llm/status"),
    refetchInterval: 6000,
  });

  const runs = runsQ.data?.items || [];
  const activeId = selectedInvestigationId || runs[0]?.id || "";
  const activeRun = runs.find((r) => r.id === activeId);

  const detailQ = useQuery({
    queryKey: ["investigation-detail", activeId],
    enabled: Boolean(activeId),
    refetchInterval: activeRun?.status === "running" ? 2000 : 8000,
    queryFn: () =>
      apiFetch<{
        investigation: InvestigationRun;
        state: {
          findings?: Array<{ kind?: string; status?: string; text?: string; evidence_ids?: string[] }>;
          assessment?: {
            classification?: string;
            severity?: string;
            confidence?: string;
            rationale_untrusted?: string;
            evidence_ids?: string[];
            no_recovery_reason?: string | null;
          };
          recommendation_id?: string | null;
          poster_id?: string | null;
        };
        budget: { steps_used: number; tokens_in: number; tokens_out: number };
        contract: Record<string, unknown>;
      }>(`/api/v1/investigations/${activeId}`),
  });

  const stepsQ = useQuery({
    queryKey: ["investigation-steps", activeId],
    enabled: Boolean(activeId),
    refetchInterval: activeRun?.status === "running" ? 1500 : 6000,
    queryFn: () => apiFetch<{ items: StepEntry[] }>(`/api/v1/investigations/${activeId}/steps`),
  });

  if (runsQ.isLoading) return <div className="text-[13px] text-[var(--cs-text-muted)]">Loading AI investigation runs...</div>;
  if (runsQ.error) return <ErrorNotice message={(runsQ.error as Error).message} />;

  const inv = detailQ.data?.investigation || activeRun;
  const durationSec =
    inv?.started_at && inv?.ended_at
      ? (
          (new Date(inv.ended_at).getTime() - new Date(inv.started_at).getTime()) /
          1000
        ).toFixed(2)
      : inv?.status === "running"
        ? "running"
        : "—";
  const assessment = detailQ.data?.state?.assessment;
  const findings = detailQ.data?.state?.findings || [];
  const steps = stepsQ.data?.items || [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[18px] font-semibold m-0">AI Investigation Workspace</h1>
          <p className="text-[12px] text-[var(--cs-text-muted)] m-0">
            Real bounded Pydantic AI tool executions, policy decisions, evidence citations, and deterministic fallbacks — no private chain-of-thought exposed.
          </p>
        </div>
        {llmQ.data ? (
          <div className="flex items-center gap-2 text-[12px]">
            <span className="px-2 py-1 bg-white border border-[var(--cs-border)] rounded-[4px] font-mono-tabular">
              {llmQ.data.provider} / {llmQ.data.model || "—"}
            </span>
            <StatusBadge status={llmQ.data.circuit === "closed" ? "ok" : "degraded"} />
          </div>
        ) : null}
      </div>

      {runs.length === 0 ? (
        <EmptyNotice message="No investigations have run yet. Trigger a lab simulation or detect endpoint activity to inspect live agent tool calls." />
      ) : (
        <>
          {inv && (
            <div className="p-3 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <div className="flex flex-wrap items-center gap-2">
                <ModeBadge mode={inv.mode} />
                <span className="text-[var(--cs-text-muted)]">
                  {inv.mode === "baseline"
                    ? "Deterministic rule & 7-signal backup scorer fallback (no LLM reasoning calls used)."
                    : `Live bounded ${inv.provider || "Gemini"} investigation grounded exclusively in policy-checked tool outputs.`}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {onOpenIncident && (
                  <button
                    type="button"
                    onClick={() => onOpenIncident(inv.incident_id)}
                    className="px-2.5 py-1 border border-[var(--cs-border)] rounded-[4px] bg-white text-[12px] font-medium hover:bg-[#eef4fb]"
                  >
                    View Incident →
                  </button>
                )}
                {detailQ.data?.state?.recommendation_id && (
                  <button
                    type="button"
                    onClick={onOpenApprovals}
                    className="px-2.5 py-1 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
                  >
                    Review Recovery Approval →
                  </button>
                )}
                {onOpenAwareness && (
                  <button
                    type="button"
                    onClick={() => onOpenAwareness(inv.incident_id)}
                    className="px-2.5 py-1 border border-[var(--cs-border)] rounded-[4px] bg-white text-[12px] font-medium hover:bg-[#eef4fb]"
                  >
                    Awareness Studio
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
            <MetricTile
              label="Run Status"
              value={inv ? inv.status : "—"}
              sub={inv?.termination_reason || "Bounded runtime"}
              tone={inv?.status === "completed" ? "ok" : inv?.status === "running" ? "accent" : "warn"}
            />
            <MetricTile
              label="Provider / Model"
              value={inv?.model || inv?.mode || "—"}
              sub={inv?.provider || "deterministic baseline"}
            />
            <MetricTile
              label="Tool Steps Used"
              value={`${inv?.steps_used ?? 0} / 14`}
              sub={`${steps.filter((s) => s.policy_decision === "denied").length} policy-denied`}
            />
            <MetricTile
              label="Input Tokens"
              value={inv?.tokens_in ? inv.tokens_in.toLocaleString() : "—"}
              sub="Budget cap: 60,000"
            />
            <MetricTile
              label="Output Tokens"
              value={inv?.tokens_out ? inv.tokens_out.toLocaleString() : "—"}
              sub="Budget cap: 8,000"
            />
            <MetricTile
              label="Duration"
              value={durationSec === "—" || durationSec === "running" ? durationSec : `${durationSec}s`}
              sub={inv?.started_at ? formatUtc(inv.started_at) : "—"}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Panel title="Investigation Runs">
              <div className="space-y-1.5 max-h-[420px] overflow-y-auto">
                {runs.map((r) => (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => onSelectInvestigation(r.id)}
                    className={`w-full text-left p-2.5 rounded-[4px] border cursor-pointer ${
                      r.id === activeId
                        ? "bg-[#eef3f8] border-[var(--cs-accent)]"
                        : "bg-white border-[var(--cs-border)] hover:bg-[#f8fafc]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold truncate">{r.incident_title}</span>
                      <SeverityBadge severity={r.incident_severity} />
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-1">
                      <ModeBadge mode={r.mode} />
                      <StatusBadge status={r.status} />
                    </div>
                    <div className="mt-1 text-[11px] font-mono-tabular text-[var(--cs-text-muted)]">
                      {r.steps_used} steps • {formatUtc(r.started_at)}
                    </div>
                  </button>
                ))}
              </div>
            </Panel>

            <div className="lg:col-span-2 space-y-4">
              <Panel
                title="Findings, Assessment & Recovery Gate"
                right={
                  detailQ.data?.state?.recommendation_id ? (
                    <button
                      type="button"
                      onClick={onOpenApprovals}
                      className="px-2.5 py-1 text-[12px] bg-[var(--cs-accent)] text-white border-0 rounded-[4px] cursor-pointer"
                    >
                      Open Approval Queue
                    </button>
                  ) : null
                }
              >
                {assessment ? (
                  <div className="space-y-3 text-[13px]">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold">{assessment.classification}</span>
                      <SeverityBadge severity={assessment.severity} />
                      <StatusBadge status={`confidence: ${assessment.confidence || "—"}`} />
                    </div>
                    {assessment.rationale_untrusted ? (
                      <div className="p-2.5 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] text-[12px]">
                        {assessment.rationale_untrusted}
                      </div>
                    ) : null}
                    {assessment.evidence_ids && assessment.evidence_ids.length > 0 ? (
                      <div className="text-[11px] font-mono-tabular text-[var(--cs-text-muted)]">
                        Cited Evidence IDs: {assessment.evidence_ids.join(", ")}
                      </div>
                    ) : null}
                    {assessment.no_recovery_reason ? (
                      <div className="text-[12px] text-[#b54708]">
                        No Recovery Reason: {assessment.no_recovery_reason}
                      </div>
                    ) : null}
                  </div>
                ) : (
                  <EmptyNotice message="Assessment details pending or handled by deterministic completion." />
                )}

                {findings.length > 0 ? (
                  <div className="mt-3 pt-3 border-t border-[var(--cs-border)] space-y-1.5">
                    <div className="text-[11px] font-semibold uppercase text-[var(--cs-text-muted)]">
                      Persisted Agent Findings ({findings.length})
                    </div>
                    {findings.map((f, idx) => (
                      <div key={idx} className="text-[12px] flex items-start gap-2">
                        <StatusBadge status={f.status || f.kind || "fact"} />
                        <span>{f.text}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
              </Panel>

              <Panel title={`Chronological Tool Call Trace (${steps.length} recorded steps)`}>
                {steps.length === 0 ? (
                  <EmptyNotice message="Zero LLM tool steps executed in this run (deterministic baseline mode)." />
                ) : (
                  <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                    <table className="w-full text-left border-collapse text-[12px]">
                      <thead>
                        <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                          <th className="py-1.5 pr-2">Step</th>
                          <th className="py-1.5 pr-3">Tool Name</th>
                          <th className="py-1.5 pr-3">Policy</th>
                          <th className="py-1.5 pr-3">Status</th>
                          <th className="py-1.5 pr-3">Evidence</th>
                          <th className="py-1.5">Duration</th>
                        </tr>
                      </thead>
                      <tbody>
                        {steps.map((st) => (
                          <>
                            <tr
                              key={st.step}
                              onClick={() =>
                                setExpandedStep(expandedStep === st.step ? null : st.step)
                              }
                              className="border-b border-[var(--cs-border)] hover:bg-[#f8fafc] cursor-pointer"
                            >
                              <td className="py-1.5 pr-2 font-mono-tabular">#{st.step}</td>
                              <td className="py-1.5 pr-3 font-mono-tabular font-semibold text-[var(--cs-accent)]">
                                {st.tool_name}
                              </td>
                              <td className="py-1.5 pr-3">
                                <StatusBadge status={st.policy_decision} />
                              </td>
                              <td className="py-1.5 pr-3">
                                <StatusBadge status={st.status} />
                              </td>
                              <td className="py-1.5 pr-3 font-mono-tabular">
                                {st.result_summary.evidence_ids.length}
                              </td>
                              <td className="py-1.5 font-mono-tabular">{st.duration_ms} ms</td>
                            </tr>
                            {expandedStep === st.step ? (
                              <tr key={`${st.step}-detail`} className="bg-[#f8fafc] border-b border-[var(--cs-border)]">
                                <td colSpan={6} className="p-3 space-y-1.5">
                                  <div>
                                    <span className="font-semibold">Summary: </span>
                                    <UntrustedText text={st.thought_summary_untrusted} />
                                  </div>
                                  {st.policy_reason ? (
                                    <div className="text-[#a61b1b]">
                                      Policy Reason: {st.policy_reason}
                                    </div>
                                  ) : null}
                                  <div className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                                    Args: {JSON.stringify(st.args)}
                                  </div>
                                  {st.result_summary.evidence_ids.length > 0 ? (
                                    <div className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                                      Evidence IDs: {st.result_summary.evidence_ids.join(", ")}
                                    </div>
                                  ) : null}
                                </td>
                              </tr>
                            ) : null}
                          </>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Panel>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Archive,
  ArrowLeft,
  ArrowRight,
  Bot,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  FileCheck2,
  FileText,
  FlaskConical,
  Play,
  Printer,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";

import { apiFetch, downloadAuthorizedBlob } from "../lib/api";
import type { HealthPayload, IncidentSummary, OverviewPayload } from "../lib/types";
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

const VERIFIED_INTEGRITY = new Set(["metadata_ok", "sampled_ok", "full_ok"]);

const DEMO_STEPS = [
  { id: 1, short: "1. Readiness", title: "Environment Readiness" },
  { id: 2, short: "2. Backup", title: "Clean Backup Preparation" },
  { id: 3, short: "3. Attack (S01)", title: "Synthetic Ransomware Simulation" },
  { id: 4, short: "4. Detection", title: "Telemetry & Rule Detection" },
  { id: 5, short: "5. AI Triage", title: "AI Investigation & Reasoning" },
  { id: 6, short: "6. Approval", title: "Human Approval Gate" },
  { id: 7, short: "7. Recovery", title: "Restoration & SHA-256 Verify" },
  { id: 8, short: "8. Awareness", title: "Security Awareness Poster" },
  { id: 9, short: "9. Report", title: "Final Lifecycle Report" },
] as const;

interface EndpointRow {
  id: string;
  hostname: string;
  status: string;
  last_heartbeat_at: string | null;
}

interface SnapshotItem {
  id: string;
  scope_id: string;
  scope_label: string;
  status: string;
  integrity_status: string;
  file_count: number;
  total_bytes: number;
  started_at: string;
  completed_at: string | null;
  last_verified_at: string | null;
}

interface ApprovalItem {
  id: string;
  kind: "restore" | "publish_poster";
  incident_id: string;
  subject_id: string;
  status: string;
  plan_hash: string;
  expires_at: string;
  created_at: string;
  file_count: number;
  snapshot_ids?: string[];
}

interface PosterListItem {
  id: string;
  incident_id: string;
  template_id: string;
  audience: string;
  status: string;
  generated_by: string;
  headline: string;
  updated_at: string;
}

interface ReportListItem {
  id: string;
  incident_id: string;
  version: number;
  status: string;
  generated_by: string;
  facts_sha256: string;
  created_at: string;
  incident_title: string;
}

export function GuidedDemoPage({
  selectedIncidentId,
  onSelectIncident,
  onOpenRoute,
  onOpenSnapshot,
  onOpenApproval,
  onOpenWorkspace,
}: {
  selectedIncidentId: string;
  onSelectIncident: (id: string) => void;
  onOpenRoute: (route: string) => void;
  onOpenSnapshot: (snapshotId: string) => void;
  onOpenApproval: (approvalId: string) => void;
  onOpenWorkspace: (investigationId?: string) => void;
}) {
  const qc = useQueryClient();
  const [step, setStep] = useState<number>(1);
  const [restoreMode, setRestoreMode] = useState<"in_place" | "side_by_side">("in_place");
  const [decisionReason, setDecisionReason] = useState(
    "Verified pre-incident clean snapshot SHA-256 hashes; approved via Guided Demo.",
  );
  const [posterTopic, setPosterTopic] = useState<
    "ransomware" | "phishing" | "password_security" | "suspicious_attachments" | "backup_hygiene" | "general_awareness"
  >("ransomware");
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const healthQ = useQuery({
    queryKey: ["health-demo"],
    queryFn: () => apiFetch<HealthPayload>("/api/v1/health"),
    refetchInterval: 8000,
  });

  const overviewQ = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewPayload>("/api/v1/overview"),
    refetchInterval: 5000,
  });

  const settingsQ = useQuery({
    queryKey: ["settings"],
    queryFn: () =>
      apiFetch<{ runtime: { lab_mode: boolean; cs_sandbox_root: string }; settings: Record<string, unknown> }>(
        "/api/v1/settings",
      ),
  });

  const endpointsQ = useQuery({
    queryKey: ["endpoints"],
    queryFn: () => apiFetch<{ items: EndpointRow[] }>("/api/v1/endpoints"),
    refetchInterval: 6000,
  });

  const primaryEndpointId = endpointsQ.data?.items[0]?.id ?? "";
  const endpointDetailQ = useQuery({
    queryKey: ["endpoint", primaryEndpointId],
    enabled: Boolean(primaryEndpointId),
    queryFn: () =>
      apiFetch<{
        endpoint: EndpointRow;
        scopes: Array<{ id: string; rel_path: string; label: string; backup_enabled: boolean }>;
      }>(`/api/v1/endpoints/${primaryEndpointId}`),
  });
  const primaryScopeId = endpointDetailQ.data?.scopes[0]?.id ?? "";

  const incidentsQ = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<{ items: IncidentSummary[] }>("/api/v1/incidents?limit=50"),
    refetchInterval: 3500,
  });

  const incidents = incidentsQ.data?.items ?? [];
  const activeIncidentId =
    selectedIncidentId && incidents.some((i) => i.id === selectedIncidentId)
      ? selectedIncidentId
      : (incidents[0]?.id ?? "");

  useEffect(() => {
    if (activeIncidentId && activeIncidentId !== selectedIncidentId) {
      onSelectIncident(activeIncidentId);
    }
  }, [activeIncidentId, selectedIncidentId, onSelectIncident]);

  const incidentDetailQ = useQuery({
    queryKey: ["incident-detail", activeIncidentId],
    enabled: Boolean(activeIncidentId),
    refetchInterval: 3000,
    queryFn: () =>
      apiFetch<{
        incident: IncidentSummary;
        detections: Array<{ id: string; rule_id: string; ts: string; severity: string; summary: string }>;
        assessment: { classification?: string; confidence?: string; rationale_untrusted?: string } | null;
        current_investigation: {
          id: string;
          mode: string;
          status: string;
          steps_used: number;
          tokens_in: number;
          tokens_out: number;
          termination_reason: string | null;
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
      }>(`/api/v1/incidents/${activeIncidentId}`),
  });

  const activeIncident = incidentDetailQ.data?.incident ?? incidents.find((i) => i.id === activeIncidentId);
  const openIncident =
    activeIncident &&
    activeIncident.status !== "resolved" &&
    activeIncident.status !== "closed_benign"
      ? activeIncident
      : null;
  const incidentCutoff = openIncident
    ? (openIncident.first_suspicious_at ?? openIncident.detected_at)
    : null;

  const snapshotsQ = useQuery({
    queryKey: ["demo-snapshots", incidentCutoff],
    refetchInterval: 5000,
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "25", offset: "0" });
      if (incidentCutoff) qs.set("before", incidentCutoff);
      return apiFetch<{
        items: SnapshotItem[];
        total: number;
        total_all?: number;
        verified_total?: number;
      }>(`/api/v1/snapshots?${qs.toString()}`);
    },
  });

  const allRecentSnapsQ = useQuery({
    queryKey: ["snapshots", 0, "all", "", ""],
    refetchInterval: 5000,
    queryFn: () =>
      apiFetch<{
        items: SnapshotItem[];
        total: number;
        total_all?: number;
        verified_total?: number;
      }>("/api/v1/snapshots?limit=25&offset=0"),
  });

  const affectedFilesQ = useQuery({
    queryKey: ["incident-files", activeIncidentId],
    enabled: Boolean(activeIncidentId),
    queryFn: () =>
      apiFetch<{
        items: Array<{
          file_id: string | null;
          rel_path_untrusted: string;
          change_type: string;
          classification: string;
          entropy_before: number | null;
          entropy_after: number | null;
        }>;
        counts?: { directly_affected: number; potentially_affected: number; total: number };
      }>(`/api/v1/incidents/${activeIncidentId}/affected-files?limit=100`),
  });

  const invId = incidentDetailQ.data?.current_investigation?.id ?? "";
  const invDetailQ = useQuery({
    queryKey: ["investigation-detail", invId],
    enabled: Boolean(invId),
    refetchInterval: incidentDetailQ.data?.current_investigation?.status === "running" ? 1800 : 6000,
    queryFn: () =>
      apiFetch<{
        investigation: {
          id: string;
          mode: string;
          status: string;
          provider: string | null;
          model: string | null;
          steps_used: number;
          tokens_in: number;
          tokens_out: number;
          termination_reason: string | null;
        };
        state: {
          findings?: Array<{ kind?: string; status?: string; text?: string }>;
          assessment?: {
            classification?: string;
            confidence?: string;
            rationale_untrusted?: string;
            no_recovery_reason?: string | null;
          };
          recommendation_id?: string | null;
          poster_id?: string | null;
        };
      }>(`/api/v1/investigations/${invId}`),
  });

  const invStepsQ = useQuery({
    queryKey: ["investigation-steps", invId],
    enabled: Boolean(invId),
    refetchInterval: incidentDetailQ.data?.current_investigation?.status === "running" ? 1500 : 6000,
    queryFn: () =>
      apiFetch<{
        items: Array<{
          step: number;
          tool_name: string;
          policy_decision: string;
          status: string;
          duration_ms: number;
          result_summary: { ok: boolean; evidence_ids: string[]; error: { message?: string } | null };
        }>;
      }>(`/api/v1/investigations/${invId}/steps`),
  });

  const approvalsQ = useQuery({
    queryKey: ["approvals"],
    refetchInterval: 3500,
    queryFn: () => apiFetch<{ items: ApprovalItem[] }>("/api/v1/approvals?limit=50"),
  });

  const incidentRestoreApproval =
    (approvalsQ.data?.items ?? []).find(
      (a) => a.incident_id === activeIncidentId && a.kind === "restore" && a.status === "pending",
    ) ??
    (approvalsQ.data?.items ?? []).find(
      (a) => a.incident_id === activeIncidentId && a.kind === "restore",
    ) ??
    null;

  const approvalDetailQ = useQuery({
    queryKey: ["approval-detail", incidentRestoreApproval?.id],
    enabled: Boolean(incidentRestoreApproval?.id),
    refetchInterval: 3000,
    queryFn: () =>
      apiFetch<{
        approval: {
          id: string;
          kind: string;
          status: string;
          plan_hash: string;
          plan_hash_valid: boolean;
          expires_at: string;
          decided_by: string | null;
          decision_reason: string | null;
        };
        recommendation: {
          id: string;
          overall_confidence: string;
          rationale_untrusted: string;
          rpo_estimate_s: number | null;
        } | null;
        verdict_items: Array<{
          file_id: string;
          snapshot_id: string;
          verdict: string;
          score: number;
          rel_path_untrusted: string;
          snapshot_completed_at: string | null;
          snapshot_integrity_status: string;
        }>;
        restoration: { id: string; status: string } | null;
      }>(`/api/v1/approvals/${incidentRestoreApproval?.id}`),
  });

  const restorationId = approvalDetailQ.data?.restoration?.id ?? "";
  const restorationQ = useQuery({
    queryKey: ["restoration-detail", restorationId],
    enabled: Boolean(restorationId),
    refetchInterval: (q) =>
      q.state.data?.status === "queued" || q.state.data?.status === "running" ? 1500 : false,
    queryFn: () =>
      apiFetch<{
        id: string;
        status: string;
        preserved_rel_dir: string | null;
        rto_s: number | null;
        data_loss_window_s: number | null;
        files: Array<{
          file_id: string;
          target_rel_path: string;
          expected_sha256: string;
          actual_sha256: string | null;
          status: string;
          error: string | null;
        }>;
      }>(`/api/v1/restorations/${restorationId}`),
  });

  const postersQ = useQuery({
    queryKey: ["posters"],
    refetchInterval: 5000,
    queryFn: () => apiFetch<{ items: PosterListItem[] }>("/api/v1/posters?limit=50"),
  });
  const incidentPoster =
    (postersQ.data?.items ?? []).find((p) => p.incident_id === activeIncidentId) ?? null;

  const posterDetailQ = useQuery({
    queryKey: ["poster-detail", incidentPoster?.id],
    enabled: Boolean(incidentPoster?.id),
    queryFn: () =>
      apiFetch<{
        poster: { id: string; status: string; generated_by: string; revision: number };
        content: { headline: string; what_happened: string };
        safety_check: { passed?: boolean; flags?: string[] };
        svg_markup: string;
        approval: { id: string; status: string; plan_hash?: string; expires_at: string } | null;
      }>(`/api/v1/posters/${incidentPoster?.id}`),
  });

  const posterApprovalDetailQ = useQuery({
    queryKey: ["approval-detail", posterDetailQ.data?.approval?.id],
    enabled: Boolean(posterDetailQ.data?.approval?.id),
    queryFn: () =>
      apiFetch<{ approval: { id: string; status: string; plan_hash: string; expires_at: string } }>(
        `/api/v1/approvals/${posterDetailQ.data?.approval?.id}`,
      ),
  });

  const reportsQ = useQuery({
    queryKey: ["reports-all"],
    refetchInterval: 6000,
    queryFn: () => apiFetch<{ items: ReportListItem[] }>("/api/v1/reports?limit=50"),
  });
  const incidentReport =
    (reportsQ.data?.items ?? []).find((r) => r.incident_id === activeIncidentId) ??
    reportsQ.data?.items[0] ??
    null;

  const reportDetailQ = useQuery({
    queryKey: ["report-detail", incidentReport?.id],
    enabled: Boolean(incidentReport?.id),
    queryFn: () =>
      apiFetch<{
        id: string;
        incident_id: string;
        facts_sha256: string;
        narrative_md: string;
        created_at: string;
      }>(`/api/v1/reports/${incidentReport?.id}`),
  });

  // Mutations
  const scanBaselineMut = useMutation({
    mutationFn: () => apiFetch(`/api/v1/scopes/${primaryScopeId}/baseline`, { method: "POST" }),
    onSuccess: () => {
      setBanner({ kind: "ok", text: "Endpoint file baseline scanned cleanly." });
      void qc.invalidateQueries({ queryKey: ["endpoints"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const backupAndVerifyMut = useMutation({
    mutationFn: async () => {
      const b = await apiFetch<{ snapshot_id: string; file_count: number }>(
        `/api/v1/scopes/${primaryScopeId}/backups`,
        { method: "POST" },
      );
      const v = await apiFetch<{ integrity_status: string; result: string }>(
        `/api/v1/snapshots/${b.snapshot_id}/verify`,
        { method: "POST", body: JSON.stringify({ depth: "full" }) },
      );
      return { ...b, ...v };
    },
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Created & full-verified snapshot ${shortHex(res.snapshot_id, 12)} (${res.file_count} files, integrity=${res.integrity_status}).`,
      });
      void qc.invalidateQueries({ queryKey: ["demo-snapshots"] });
      void qc.invalidateQueries({ queryKey: ["snapshots"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const verifySnapMut = useMutation({
    mutationFn: (snapId: string) =>
      apiFetch<{ integrity_status: string; files_checked: number }>(
        `/api/v1/snapshots/${snapId}/verify`,
        { method: "POST", body: JSON.stringify({ depth: "full" }) },
      ),
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Full SHA-256 verification completed: status=${res.integrity_status}.`,
      });
      void qc.invalidateQueries({ queryKey: ["demo-snapshots"] });
      void qc.invalidateQueries({ queryKey: ["snapshots"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const simS01Mut = useMutation({
    mutationFn: () =>
      apiFetch<{ run_id: string; scenario_id: string }>("/api/v1/lab/simulations", {
        method: "POST",
        body: JSON.stringify({ scenario_id: "S01" }),
      }),
    onSuccess: () => {
      setBanner({
        kind: "ok",
        text: "S01 synthetic ransomware simulation started in sandbox. Telemetry & rules R1–R3 will trigger automatically.",
      });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
      setStep(4);
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const reinvestigateMut = useMutation({
    mutationFn: (mode: "agent" | "baseline") =>
      apiFetch(`/api/v1/incidents/${activeIncidentId}/reinvestigate`, {
        method: "POST",
        body: JSON.stringify({ mode }),
      }),
    onSuccess: (_res, mode) => {
      setBanner({
        kind: "ok",
        text: `Queued fresh ${mode} investigation. Live tool trace and recommendation will update automatically.`,
      });
      void qc.invalidateQueries({ queryKey: ["incident-detail", activeIncidentId] });
      void qc.invalidateQueries({ queryKey: ["investigations"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const approveRestoreMut = useMutation({
    mutationFn: (decision: "approve" | "reject") => {
      const appr = approvalDetailQ.data?.approval;
      if (!appr) throw new Error("No approval loaded.");
      return apiFetch(`/api/v1/approvals/${appr.id}/decision`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          plan_hash: appr.plan_hash,
          restore_mode: restoreMode,
          reason: decisionReason.trim() || `Guided Demo ${decision}`,
        }),
      });
    },
    onSuccess: (_res, decision) => {
      setBanner({
        kind: "ok",
        text:
          decision === "approve"
            ? "Recovery approved! Background worker is restoring files and verifying SHA-256 checksums."
            : "Proposal rejected. You can request a fresh recommendation if needed.",
      });
      void qc.invalidateQueries({ queryKey: ["approvals"] });
      void qc.invalidateQueries({ queryKey: ["approval-detail", incidentRestoreApproval?.id] });
      void qc.invalidateQueries({ queryKey: ["incident-detail", activeIncidentId] });
      if (decision === "approve") setStep(7);
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const generatePosterMut = useMutation({
    mutationFn: () =>
      apiFetch<{ poster: { id: string } }>("/api/v1/posters/generate", {
        method: "POST",
        body: JSON.stringify({
          incident_id: activeIncidentId,
          template_id: "ransomware_alert",
          audience: "all_staff",
          topic: posterTopic,
          use_ai: true,
        }),
      }),
    onSuccess: () => {
      setBanner({ kind: "ok", text: "Generated incident-specific awareness poster draft." });
      void qc.invalidateQueries({ queryKey: ["posters"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const requestPublishMut = useMutation({
    mutationFn: (posterId: string) =>
      apiFetch(`/api/v1/posters/${posterId}/request-publish`, {
        method: "POST",
        body: JSON.stringify({ audience: "all_staff" }),
      }),
    onSuccess: () => {
      setBanner({ kind: "ok", text: "Poster queued for publish approval." });
      void qc.invalidateQueries({ queryKey: ["poster-detail", incidentPoster?.id] });
      void qc.invalidateQueries({ queryKey: ["approvals"] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  const approvePosterMut = useMutation({
    mutationFn: () => {
      const pAppr = posterApprovalDetailQ.data?.approval;
      if (!pAppr) throw new Error("No poster publish approval pending.");
      return apiFetch(`/api/v1/approvals/${pAppr.id}/decision`, {
        method: "POST",
        body: JSON.stringify({
          decision: "approve",
          plan_hash: pAppr.plan_hash,
          reason: "Verified poster safety check and approved publication via Guided Demo.",
        }),
      });
    },
    onSuccess: () => {
      setBanner({ kind: "ok", text: "Poster publish approval submitted." });
      void qc.invalidateQueries({ queryKey: ["posters"] });
      void qc.invalidateQueries({ queryKey: ["poster-detail", incidentPoster?.id] });
    },
    onError: (e) => setBanner({ kind: "err", text: (e as Error).message }),
  });

  // Real derived readiness & step completion flags (zero fabricated state)
  const collectorOnline = healthQ.data?.collector_status === "online";
  const geminiConfigured = Boolean(overviewQ.data?.agent?.configured);
  const labEnabled = Boolean(
    settingsQ.data?.runtime?.lab_mode ?? overviewQ.data?.lab_mode ?? false,
  );
  const candidatePreSnaps = (snapshotsQ.data?.items ?? []).filter((s) => s.status === "complete");
  const verifiedPreSnap =
    candidatePreSnaps.find((s) => VERIFIED_INTEGRITY.has(s.integrity_status)) ?? null;

  const stepDone: Record<number, boolean> = {
    1: Boolean(collectorOnline && primaryScopeId && verifiedPreSnap),
    2: Boolean(verifiedPreSnap),
    3: Boolean(activeIncident),
    4: Boolean(activeIncident && (incidentDetailQ.data?.detections.length ?? 0) > 0),
    5: Boolean(
      invDetailQ.data &&
        invDetailQ.data.investigation.status !== "running" &&
        invDetailQ.data.investigation.status !== "queued",
    ),
    6: Boolean(
      approvalDetailQ.data?.approval.status === "consumed" ||
        approvalDetailQ.data?.approval.status === "approved" ||
        activeIncident?.status === "resolved",
    ),
    7: Boolean(restorationQ.data?.status === "verified" || activeIncident?.status === "resolved"),
    8: Boolean(posterDetailQ.data?.poster.status === "published"),
    9: Boolean(incidentReport),
  };

  const restoreApproval = approvalDetailQ.data?.approval;
  const restoreExpiry = formatApprovalExpiry(restoreApproval?.expires_at);

  return (
    <div className="space-y-4">
      {/* Header & Incident Context Selector */}
      <div className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px] p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-[14px] font-semibold text-[var(--cs-text)]">
            Guided End-to-End Resilience Walkthrough
          </div>
          <div className="text-[12px] text-[var(--cs-text-muted)]">
            Follow every stage from readiness and verified backup through S01 simulation, AI triage,
            human approval, recovery verification, awareness, and final report.
          </div>
        </div>
        {incidents.length > 0 && (
          <div className="flex items-center gap-2 text-[12px]">
            <span className="text-[var(--cs-text-muted)] font-medium">Active Incident:</span>
            <select
              aria-label="Select incident for guided walkthrough"
              value={activeIncidentId}
              onChange={(e) => onSelectIncident(e.target.value)}
              className="border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1 bg-white text-[12px] max-w-[320px]"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.title} ({inc.status}) — {shortHex(inc.id, 10)}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Horizontal 9-Step Progress Stepper */}
      <div className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px] p-2.5 overflow-x-auto">
        <div className="flex items-center gap-1.5 min-w-[820px]">
          {DEMO_STEPS.map((s) => {
            const active = step === s.id;
            const complete = stepDone[s.id];
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => setStep(s.id)}
                className={`flex-1 min-w-0 px-2.5 py-2 rounded-[4px] border text-left transition-colors ${
                  active
                    ? "border-[var(--cs-accent)] bg-[#eef4fb] text-[var(--cs-accent)]"
                    : complete
                      ? "border-[#b7dfc5] bg-[#f4fbf6] text-[#2e7d4f]"
                      : "border-[var(--cs-border)] bg-white text-[var(--cs-text-muted)] hover:bg-[#f8fafc]"
                }`}
              >
                <div className="flex items-center justify-between gap-1 text-[11px] font-semibold">
                  <span className="truncate">{s.short}</span>
                  {complete && <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {(overviewQ.error || incidentsQ.error || endpointsQ.error) && (
        <ErrorNotice
          message={
            (overviewQ.error as Error)?.message ||
            (incidentsQ.error as Error)?.message ||
            (endpointsQ.error as Error)?.message ||
            "Failed to load live demo state."
          }
        />
      )}

      {banner && (
        <div
          className={`px-3.5 py-2.5 rounded-[4px] border text-[13px] flex items-center justify-between gap-2 ${
            banner.kind === "ok"
              ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
              : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
          }`}
        >
          <span>{banner.text}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="text-[11px] underline shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* STEP 1: READINESS */}
      {step === 1 && (
        <Panel
          title="Step 1 · Environment Readiness"
          subtitle="Verify real-time collector telemetry, AI configuration, sandbox lab safety mode, and clean backup availability"
          actions={
            <button
              type="button"
              onClick={() => setStep(2)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
            >
              Next: Backup Preparation
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-[12px]">
            <div className="p-3 border border-[var(--cs-border)] rounded-[4px] bg-[#fafbfc] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">Endpoint Collector</span>
                <StatusBadge value={healthQ.data?.collector_status ?? "checking"} />
              </div>
              <div className="text-[var(--cs-text-muted)]">
                Watches the isolated sandbox folder in user mode and sends signed heartbeats every few
                seconds.
              </div>
              <div className="font-mono-tabular text-[11px]">
                Scope: {primaryScopeId ? shortHex(primaryScopeId, 12) : "Not registered"}
              </div>
              {primaryScopeId && (
                <button
                  type="button"
                  disabled={scanBaselineMut.isPending}
                  onClick={() => scanBaselineMut.mutate()}
                  className="text-[11px] font-medium text-[var(--cs-accent)] hover:underline"
                >
                  {scanBaselineMut.isPending ? "Scanning..." : "Refresh Baseline Hashes"}
                </button>
              )}
            </div>

            <div className="p-3 border border-[var(--cs-border)] rounded-[4px] bg-[#fafbfc] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">AI Provider (Gemini)</span>
                <StatusBadge value={geminiConfigured ? "ok" : "degraded"} />
              </div>
              <div className="text-[var(--cs-text-muted)]">
                Investigates incidents using bounded read/assess tools and falls back deterministically
                if quota or network fails.
              </div>
              <div className="font-mono-tabular text-[11px]">
                Model: {overviewQ.data?.agent.model || "—"} · Circuit:{" "}
                {overviewQ.data?.agent.circuit_state ?? "—"}
              </div>
            </div>

            <div className="p-3 border border-[var(--cs-border)] rounded-[4px] bg-[#fafbfc] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">Lab Simulation Mode</span>
                <StatusBadge value={labEnabled ? "ok" : "offline"} />
              </div>
              <div className="text-[var(--cs-text-muted)]">
                Allows safe synthetic attack tests strictly inside{" "}
                <code className="font-mono-tabular">SandboxFS</code> without touching host files.
              </div>
              {!labEnabled && (
                <button
                  type="button"
                  onClick={() => onOpenRoute("Settings")}
                  className="text-[11px] font-medium text-[var(--cs-accent)] hover:underline"
                >
                  Inspect Settings →
                </button>
              )}
            </div>

            <div className="p-3 border border-[var(--cs-border)] rounded-[4px] bg-[#fafbfc] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold">Clean Pre-Incident Backup</span>
                <StatusBadge value={verifiedPreSnap ? verifiedPreSnap.integrity_status : "unverified"} />
              </div>
              <div className="text-[var(--cs-text-muted)]">
                {incidentCutoff
                  ? `Checks snapshots completed strictly before active incident boundary (${formatUtc(incidentCutoff)}).`
                  : "Checks that a verified clean snapshot exists before triggering S01."}
              </div>
              <div className="font-mono-tabular text-[11px]">
                {verifiedPreSnap
                  ? `${shortHex(verifiedPreSnap.id, 12)} (${formatUtc(verifiedPreSnap.completed_at)})`
                  : "No verified pre-incident snapshot found yet"}
              </div>
            </div>
          </div>
        </Panel>
      )}

      {/* STEP 2: BACKUP PREPARATION */}
      {step === 2 && (
        <Panel
          title="Step 2 · Backup Preparation & Clean-Point Verification"
          subtitle="Ensure a verified pre-incident backup exists before running or recovering an attack"
          actions={
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!primaryScopeId || backupAndVerifyMut.isPending}
                title={
                  !primaryScopeId
                    ? "Register an endpoint scope first."
                    : "Create a new backup snapshot and run full SHA-256 verification"
                }
                onClick={() => backupAndVerifyMut.mutate()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium disabled:opacity-45"
              >
                <Archive className="w-3.5 h-3.5" />
                {backupAndVerifyMut.isPending ? "Creating & Verifying..." : "Create & Verify Backup"}
              </button>
              <button
                type="button"
                onClick={() => setStep(3)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
              >
                Next: Trigger Simulation
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          }
        >
          <div className="space-y-3 text-[12px]">
            {incidentCutoff && (
              <div className="p-3 bg-[#fbf3dc] border border-[#e7d49c] rounded-[4px] text-[#5c3d00]">
                <strong>Clean-Point Rule Enforced:</strong> Active open incident started at{" "}
                <span className="font-mono-tabular">{formatUtc(incidentCutoff)}</span>. Any backup
                taken at or after that timestamp may contain encrypted files and is excluded from clean
                recovery suitability.
              </div>
            )}

            {verifiedPreSnap ? (
              <div className="p-3 bg-[#e8f4ec] border border-[#b7dfc5] rounded-[4px] text-[#2e7d4f] flex flex-wrap items-center justify-between gap-2">
                <span>
                  Suitable verified snapshot available:{" "}
                  <strong className="font-mono-tabular">{verifiedPreSnap.id}</strong> (completed{" "}
                  {formatUtc(verifiedPreSnap.completed_at)}, status={verifiedPreSnap.integrity_status})
                </span>
                <button
                  type="button"
                  onClick={() => onOpenSnapshot(verifiedPreSnap.id)}
                  className="text-[12px] font-medium underline"
                >
                  Inspect Snapshot Manifest →
                </button>
              </div>
            ) : (
              <EmptyNotice message="No verified clean snapshot found before the active boundary. Create & verify a clean backup on a healthy sandbox, or inspect older snapshots in Backup and Recovery." />
            )}

            {(allRecentSnapsQ.data?.items ?? []).length > 0 && (
              <div className="overflow-x-auto border border-[var(--cs-border)] rounded-[4px]">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                    <tr>
                      <th className="py-2 px-3">Snapshot</th>
                      <th className="py-2 px-3">Completed (UTC)</th>
                      <th className="py-2 px-3">Integrity</th>
                      <th className="py-2 px-3">Recovery Suitability</th>
                      <th className="py-2 px-3">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--cs-border)]">
                    {(candidatePreSnaps.length > 0
                      ? candidatePreSnaps
                      : (allRecentSnapsQ.data?.items ?? [])
                    )
                      .slice(0, 8)
                      .map((snap) => {
                        const comp = snap.completed_at ?? snap.started_at;
                        const postIncident = Boolean(incidentCutoff && comp >= incidentCutoff);
                        const isVer = VERIFIED_INTEGRITY.has(snap.integrity_status);
                        return (
                          <tr key={snap.id}>
                            <td className="py-2 px-3 font-mono-tabular text-[var(--cs-accent)]">
                              <button
                                type="button"
                                onClick={() => onOpenSnapshot(snap.id)}
                                className="hover:underline"
                              >
                                {shortHex(snap.id, 14)}
                              </button>
                            </td>
                            <td className="py-2 px-3 font-mono-tabular">{formatUtc(comp)}</td>
                            <td className="py-2 px-3">
                              <StatusBadge value={snap.integrity_status} />
                            </td>
                            <td className="py-2 px-3">
                              {postIncident ? (
                                <span className="text-[#a61b1b] font-medium">
                                  Post-incident window (unsuitable)
                                </span>
                              ) : isVer ? (
                                <span className="text-[#2e7d4f] font-medium">
                                  Clean & verified candidate
                                </span>
                              ) : (
                                <span className="text-[#946200]">Needs full SHA-256 verify</span>
                              )}
                            </td>
                            <td className="py-2 px-3">
                              {!postIncident && !isVer && (
                                <button
                                  type="button"
                                  disabled={verifySnapMut.isPending}
                                  onClick={() => verifySnapMut.mutate(snap.id)}
                                  className="px-2 py-0.5 text-[11px] border border-[var(--cs-accent)] text-[var(--cs-accent)] rounded"
                                >
                                  Verify Full SHA-256
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </Panel>
      )}

      {/* STEP 3: ATTACK SIMULATION */}
      {step === 3 && (
        <Panel
          title="Step 3 · Synthetic Attack Simulation (S01)"
          subtitle="Execute a reversible synthetic ransomware burst inside the sandbox (or resume reviewing the selected incident)"
          actions={
            <button
              type="button"
              onClick={() => setStep(4)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium"
            >
              Inspect Detected Incident
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          <div className="space-y-3 text-[13px]">
            <p className="text-[var(--cs-text-muted)] m-0">
              Scenario <strong>S01 (Synthetic Ransomware Burst)</strong> rapidly rewrites and renames
              synthetic sandbox files with <code>.locked</code> extensions and creates a harmless lab
              ransom note, triggering detection rules <strong>R1</strong> (burst write),{" "}
              <strong>R2</strong> (extension rename), and <strong>R3</strong> (entropy spike).
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={!labEnabled || !verifiedPreSnap || simS01Mut.isPending}
                onClick={() => simS01Mut.mutate()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[4px] bg-[#a61b1b] text-white text-[13px] font-medium disabled:opacity-45"
              >
                <FlaskConical className="w-4 h-4" />
                {simS01Mut.isPending ? "Starting S01..." : "Trigger S01 Ransomware Simulation"}
              </button>
              {activeIncident && (
                <button
                  type="button"
                  onClick={() => setStep(4)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[4px] bg-[var(--cs-accent)] text-white text-[13px] font-medium"
                >
                  <Play className="w-3.5 h-3.5" />
                  Continue with Existing Incident ({shortHex(activeIncident.id, 10)})
                </button>
              )}
            </div>
            {(!labEnabled || !verifiedPreSnap) && (
              <div className="text-[12px] text-[#946200]">
                {!labEnabled
                  ? "Simulation disabled because LAB_MODE is false on this server."
                  : "Verify a clean pre-incident backup in Step 2 before launching a new S01 simulation."}
              </div>
            )}
          </div>
        </Panel>
      )}

      {/* STEP 4: DETECTION */}
      {step === 4 && (
        <Panel
          title="Step 4 · Incident Detection & Affected Files"
          subtitle="Real-time rule correlation and affected file lineage observed by the collector"
          actions={
            <button
              type="button"
              onClick={() => setStep(5)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
            >
              Next: AI Investigation
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          {!activeIncident ? (
            <EmptyNotice message="No incident selected or detected yet. Trigger S01 in Step 3 and allow a few seconds for collector telemetry." />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[12px]">
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Severity & Status</div>
                  <div className="flex items-center gap-1.5 mt-1">
                    <SeverityBadge severity={activeIncident.severity} />
                    <StatusBadge status={activeIncident.status} />
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Triggered Rules</div>
                  <div className="font-mono-tabular font-semibold mt-1">
                    {Array.from(
                      new Set((incidentDetailQ.data?.detections ?? []).map((d) => d.rule_id)),
                    ).join(", ") || "Waiting..."}
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">First Suspicious Event</div>
                  <div className="font-mono-tabular mt-1">
                    {formatUtc(activeIncident.first_suspicious_at ?? activeIncident.detected_at)}
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Affected Files</div>
                  <div className="font-mono-tabular font-semibold mt-1">
                    {affectedFilesQ.data?.counts
                      ? `${affectedFilesQ.data.counts.directly_affected} direct / ${affectedFilesQ.data.counts.total} total`
                      : `${affectedFilesQ.data?.items.length ?? 0} files`}
                  </div>
                </div>
              </div>

              {(incidentDetailQ.data?.detections ?? []).length > 0 && (
                <div className="space-y-1.5 text-[12px]">
                  <div className="font-semibold">Detection Signals</div>
                  {incidentDetailQ.data?.detections.map((d) => (
                    <div
                      key={d.id}
                      className="px-3 py-2 border border-[var(--cs-border)] rounded bg-white flex items-center justify-between gap-2"
                    >
                      <div>
                        <span className="font-mono-tabular font-semibold text-[var(--cs-accent)] mr-2">
                          {d.rule_id}
                        </span>
                        <span>{d.summary}</span>
                      </div>
                      <span className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                        {formatUtc(d.ts)}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {(affectedFilesQ.data?.items ?? []).length > 0 && (
                <div className="overflow-x-auto max-h-[220px] overflow-y-auto border border-[var(--cs-border)] rounded-[4px]">
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                      <tr>
                        <th className="py-1.5 px-3">Path (Untrusted)</th>
                        <th className="py-1.5 px-2">Scope</th>
                        <th className="py-1.5 px-2">Change</th>
                        <th className="py-1.5 px-2">Entropy</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--cs-border)]">
                      {affectedFilesQ.data?.items.slice(0, 20).map((f, idx) => (
                        <tr key={`${f.rel_path_untrusted}-${idx}`}>
                          <td className="py-1.5 px-3 font-mono-tabular">{f.rel_path_untrusted}</td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={f.classification} />
                          </td>
                          <td className="py-1.5 px-2 font-mono-tabular">{f.change_type}</td>
                          <td className="py-1.5 px-2 font-mono-tabular">
                            {f.entropy_before?.toFixed(2) ?? "—"} →{" "}
                            {f.entropy_after?.toFixed(2) ?? "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      {/* STEP 5: AI INVESTIGATION */}
      {step === 5 && (
        <Panel
          title="Step 5 · AI Investigation & Recovery Proposal"
          subtitle="Live chronological agent tool trace (Gemini AI vs deterministic fallback)"
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {activeIncident &&
                activeIncident.status !== "resolved" &&
                activeIncident.status !== "closed_benign" && (
                  <>
                    <button
                      type="button"
                      disabled={
                        reinvestigateMut.isPending || invDetailQ.data?.investigation.status === "running"
                      }
                      onClick={() => reinvestigateMut.mutate("agent")}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-[var(--cs-border)] rounded-[4px] bg-white text-[12px] font-medium disabled:opacity-45"
                    >
                      <Bot className="w-3.5 h-3.5" />
                      Re-run Gemini Agent
                    </button>
                    <button
                      type="button"
                      disabled={
                        reinvestigateMut.isPending || invDetailQ.data?.investigation.status === "running"
                      }
                      onClick={() => reinvestigateMut.mutate("baseline")}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 border border-[var(--cs-border)] rounded-[4px] bg-white text-[12px] font-medium disabled:opacity-45"
                    >
                      <Cpu className="w-3.5 h-3.5" />
                      Run Baseline Fallback
                    </button>
                  </>
                )}
              <button
                type="button"
                onClick={() => setStep(6)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
              >
                Next: Human Approval
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          }
        >
          {!invDetailQ.data ? (
            <EmptyNotice message="No investigation recorded for this incident yet. Click Re-run Gemini Agent above to start." />
          ) : (
            <div className="space-y-4">
              <div className="p-3 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                <div className="flex items-center gap-2">
                  <ModeBadge mode={invDetailQ.data.investigation.mode} />
                  <StatusBadge value={invDetailQ.data.investigation.status} />
                  <span className="font-mono-tabular text-[var(--cs-text-muted)]">
                    Provider: {invDetailQ.data.investigation.provider || "—"} · Model:{" "}
                    {invDetailQ.data.investigation.model || "—"}
                  </span>
                </div>
                <div className="flex items-center gap-3 font-mono-tabular text-[var(--cs-text-muted)]">
                  <span>Steps: {invDetailQ.data.investigation.steps_used}</span>
                  <span>
                    Tokens: {invDetailQ.data.investigation.tokens_in}/
                    {invDetailQ.data.investigation.tokens_out}
                  </span>
                  <button
                    type="button"
                    onClick={() => onOpenWorkspace(invDetailQ.data.investigation.id)}
                    className="text-[var(--cs-accent)] hover:underline font-sans font-medium"
                  >
                    Full Trace →
                  </button>
                </div>
              </div>

              {invDetailQ.data.state.assessment?.rationale_untrusted && (
                <UntrustedText
                  text={invDetailQ.data.state.assessment.rationale_untrusted}
                  label="Investigation Assessment Rationale"
                />
              )}

              {activeIncident?.status === "needs_human" && (
                <div className="p-3 bg-[#fbf3dc] border border-[#e7d49c] rounded-[4px] text-[12px] text-[#5c3d00]">
                  Incident currently needs human action{" "}
                  {invDetailQ.data.state.assessment?.no_recovery_reason
                    ? `(${invDetailQ.data.state.assessment.no_recovery_reason})`
                    : ""}
                  . Click <strong>Re-run Gemini Agent</strong> above to assess verified pre-incident
                  snapshots and propose a fresh recovery approval.
                </div>
              )}

              {(invStepsQ.data?.items ?? []).length > 0 && (
                <div className="overflow-x-auto max-h-[240px] overflow-y-auto border border-[var(--cs-border)] rounded-[4px]">
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                      <tr>
                        <th className="py-1.5 px-3">#</th>
                        <th className="py-1.5 px-2">Tool Call</th>
                        <th className="py-1.5 px-2">Policy</th>
                        <th className="py-1.5 px-2">Result</th>
                        <th className="py-1.5 px-2">Latency</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--cs-border)]">
                      {invStepsQ.data?.items.map((st) => (
                        <tr key={st.step}>
                          <td className="py-1.5 px-3 font-mono-tabular">{st.step}</td>
                          <td className="py-1.5 px-2 font-mono-tabular font-medium">
                            {st.tool_name}
                          </td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={st.policy_decision} />
                          </td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={st.status} />
                          </td>
                          <td className="py-1.5 px-2 font-mono-tabular text-[var(--cs-text-muted)]">
                            {st.duration_ms}ms
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      {/* STEP 6: HUMAN APPROVAL */}
      {step === 6 && (
        <Panel
          title="Step 6 · Human Recovery Approval Gate"
          subtitle="Explicit operator confirmation of canonical plan_hash before any file restoration can execute"
          actions={
            <div className="flex items-center gap-2">
              {restoreApproval && (
                <button
                  type="button"
                  onClick={() => onOpenApproval(restoreApproval.id)}
                  className="text-[12px] font-medium text-[var(--cs-accent)] hover:underline"
                >
                  Open in Approvals Page →
                </button>
              )}
              <button
                type="button"
                onClick={() => setStep(7)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium"
              >
                Next: Recovery Status
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          }
        >
          {!restoreApproval || !approvalDetailQ.data ? (
            <div className="space-y-3">
              <EmptyNotice message="No restore approval exists for this incident yet." />
              {activeIncident &&
                activeIncident.status !== "resolved" &&
                activeIncident.status !== "closed_benign" && (
                  <button
                    type="button"
                    disabled={reinvestigateMut.isPending}
                    onClick={() => reinvestigateMut.mutate("agent")}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    Request Fresh Recommendation (AI)
                  </button>
                )}
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[12px]">
                <div className="p-3 bg-[#fafbfc] border border-[var(--cs-border)] rounded-[4px]">
                  <div className="text-[var(--cs-text-muted)]">Approval Status & Expiry</div>
                  <div className="flex flex-wrap items-center gap-1.5 mt-1">
                    <StatusBadge value={restoreApproval.status} />
                    <span className="inline-flex items-center gap-1 text-[11px] text-[var(--cs-text-muted)]">
                      <Clock className="w-3 h-3" />
                      {restoreExpiry.label}
                    </span>
                  </div>
                </div>
                <div className="p-3 bg-[#fafbfc] border border-[var(--cs-border)] rounded-[4px]">
                  <div className="text-[var(--cs-text-muted)]">Cryptographic Plan Integrity</div>
                  <div className="mt-1 font-medium flex items-center gap-1">
                    <ShieldCheck
                      className={`w-3.5 h-3.5 ${
                        restoreApproval.plan_hash_valid ? "text-[#2e7d4f]" : "text-[#a61b1b]"
                      }`}
                    />
                    {restoreApproval.plan_hash_valid ? "SHA-256 Verified" : "Hash Mismatch"}
                  </div>
                </div>
                <div className="p-3 bg-[#fafbfc] border border-[var(--cs-border)] rounded-[4px]">
                  <div className="text-[var(--cs-text-muted)]">Files / Recommended Snapshot</div>
                  <div className="font-mono-tabular mt-1">
                    {approvalDetailQ.data.verdict_items.length} files ·{" "}
                    {approvalDetailQ.data.verdict_items[0]?.snapshot_id ? (
                      <button
                        type="button"
                        onClick={() =>
                          onOpenSnapshot(approvalDetailQ.data!.verdict_items[0].snapshot_id)
                        }
                        className="text-[var(--cs-accent)] hover:underline"
                      >
                        {shortHex(approvalDetailQ.data.verdict_items[0].snapshot_id, 12)}
                      </button>
                    ) : (
                      "—"
                    )}
                  </div>
                </div>
              </div>

              {restoreApproval.status === "pending" ? (
                <div className="p-3.5 border border-[var(--cs-border)] rounded-[4px] space-y-3 bg-white">
                  <div className="flex flex-wrap items-center gap-3 text-[12px]">
                    <span className="font-medium">Restore Mode:</span>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="demoRestoreMode"
                        checked={restoreMode === "in_place"}
                        onChange={() => setRestoreMode("in_place")}
                      />
                      in_place (quarantine encrypted copies + atomic swap)
                    </label>
                    <label className="inline-flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="demoRestoreMode"
                        checked={restoreMode === "side_by_side"}
                        onChange={() => setRestoreMode("side_by_side")}
                      />
                      side_by_side
                    </label>
                  </div>
                  <input
                    type="text"
                    aria-label="Operator decision reason"
                    value={decisionReason}
                    onChange={(e) => setDecisionReason(e.target.value)}
                    className="w-full text-[13px] border border-[var(--cs-border)] rounded-[4px] px-3 py-1.5"
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={!restoreApproval.plan_hash_valid || approveRestoreMut.isPending}
                      onClick={() => approveRestoreMut.mutate("approve")}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[4px] bg-[var(--cs-sev-ok)] text-white text-[13px] font-medium disabled:opacity-50"
                    >
                      <CheckCircle2 className="w-4 h-4" />
                      {approveRestoreMut.isPending ? "Submitting..." : "Approve & Execute Restore"}
                    </button>
                    <button
                      type="button"
                      disabled={approveRestoreMut.isPending}
                      onClick={() => approveRestoreMut.mutate("reject")}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-[4px] border border-[var(--cs-sev-critical)] text-[var(--cs-sev-critical)] text-[13px] font-medium disabled:opacity-50"
                    >
                      <XCircle className="w-4 h-4" />
                      Reject Proposal
                    </button>
                  </div>
                </div>
              ) : (
                <div className="p-3 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] space-y-2 text-[12px]">
                  <div className="flex items-center gap-2 font-semibold">
                    <ShieldAlert className="w-4 h-4 text-[#946200]" />
                    <span>Approve unavailable (status: {restoreApproval.status})</span>
                  </div>
                  <div className="text-[var(--cs-text-muted)]">
                    {restoreApproval.status === "expired"
                      ? `This approval expired on ${formatUtc(restoreApproval.expires_at)}. Generate a fresh recommendation below without resetting history.`
                      : restoreApproval.status === "consumed"
                        ? "Already approved and executed cleanly — proceed to Step 7."
                        : "Request a fresh recommendation to create a new pending approval."}
                  </div>
                  {restoreApproval.status !== "consumed" &&
                    restoreApproval.status !== "approved" &&
                    activeIncident &&
                    activeIncident.status !== "resolved" && (
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          disabled={reinvestigateMut.isPending}
                          onClick={() => reinvestigateMut.mutate("agent")}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          Request Fresh Recommendation (AI)
                        </button>
                        <button
                          type="button"
                          disabled={reinvestigateMut.isPending}
                          onClick={() => reinvestigateMut.mutate("baseline")}
                          className="px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium"
                        >
                          Request Fresh Baseline Plan
                        </button>
                      </div>
                    )}
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      {/* STEP 7: RECOVERY */}
      {step === 7 && (
        <Panel
          title="Step 7 · Recovery Execution & SHA-256 Verification"
          subtitle="Live background restoration metrics, preserved damaged files, and byte-for-byte hash checks"
          actions={
            <button
              type="button"
              onClick={() => setStep(8)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
            >
              Next: Awareness Poster
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          {!restorationQ.data ? (
            <EmptyNotice message="No restoration job has started for this incident yet. Approve the recovery plan in Step 6 first." />
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[12px]">
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Restoration Status</div>
                  <div className="mt-1">
                    <StatusBadge value={restorationQ.data.status} />
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Files Verified</div>
                  <div className="font-mono-tabular font-semibold mt-1">
                    {
                      restorationQ.data.files.filter(
                        (f) => f.actual_sha256 && f.actual_sha256 === f.expected_sha256,
                      ).length
                    }{" "}
                    / {restorationQ.data.files.length}
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Recovery Time (RTO)</div>
                  <div className="font-mono-tabular font-semibold mt-1">
                    {restorationQ.data.rto_s !== null
                      ? `${restorationQ.data.rto_s.toFixed(3)}s`
                      : "Running..."}
                  </div>
                </div>
                <div className="p-2.5 bg-[#fafbfc] border border-[var(--cs-border)] rounded">
                  <div className="text-[var(--cs-text-muted)]">Data Loss Window</div>
                  <div className="font-mono-tabular font-semibold mt-1">
                    {restorationQ.data.data_loss_window_s !== null
                      ? `${restorationQ.data.data_loss_window_s.toFixed(1)}s`
                      : "—"}
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto max-h-[240px] overflow-y-auto border border-[var(--cs-border)] rounded-[4px]">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead className="bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                    <tr>
                      <th className="py-1.5 px-3">Restored File</th>
                      <th className="py-1.5 px-2">Status</th>
                      <th className="py-1.5 px-2">SHA-256 Verification</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--cs-border)]">
                    {restorationQ.data.files.map((f) => {
                      const ok = Boolean(f.actual_sha256 && f.actual_sha256 === f.expected_sha256);
                      return (
                        <tr key={`${f.file_id}-${f.target_rel_path}`}>
                          <td className="py-1.5 px-3 font-mono-tabular">{f.target_rel_path}</td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={f.status} />
                          </td>
                          <td className="py-1.5 px-2 font-mono-tabular text-[11px]">
                            {ok ? (
                              <span className="inline-flex items-center gap-1 text-[#2e7d4f]">
                                <FileCheck2 className="w-3.5 h-3.5" />
                                {f.actual_sha256?.slice(0, 14)}...
                              </span>
                            ) : (
                              f.error ?? "Pending"
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* STEP 8: AWARENESS */}
      {step === 8 && (
        <Panel
          title="Step 8 · Incident-Specific Cybersecurity Awareness"
          subtitle="Generate, safety-scan, approve for publication, and export fact-grounded awareness training"
          actions={
            <button
              type="button"
              onClick={() => setStep(9)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
            >
              Next: Final Report
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          {!activeIncidentId ? (
            <EmptyNotice message="Select an incident to generate an incident-linked awareness poster." />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <select
                  aria-label="Awareness topic"
                  value={posterTopic}
                  onChange={(e) => setPosterTopic(e.target.value as typeof posterTopic)}
                  className="border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1.5 bg-white"
                >
                  <option value="ransomware">Ransomware Awareness</option>
                  <option value="phishing">Phishing & Suspicious Email</option>
                  <option value="password_security">Password & Account Security</option>
                  <option value="suspicious_attachments">Suspicious Attachments</option>
                  <option value="backup_hygiene">Backup & Recovery Hygiene</option>
                  <option value="general_awareness">General Awareness</option>
                </select>
                <button
                  type="button"
                  disabled={generatePosterMut.isPending}
                  onClick={() => generatePosterMut.mutate()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white font-medium disabled:opacity-50"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {generatePosterMut.isPending ? "Generating..." : "Generate Poster"}
                </button>
                {posterDetailQ.data && posterDetailQ.data.poster.status !== "published" && (
                  <>
                    {!posterDetailQ.data.approval && (
                      <button
                        type="button"
                        disabled={requestPublishMut.isPending}
                        onClick={() => requestPublishMut.mutate(posterDetailQ.data!.poster.id)}
                        className="px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white font-medium"
                      >
                        Request Publish Approval
                      </button>
                    )}
                    {posterApprovalDetailQ.data?.approval.status === "pending" && (
                      <button
                        type="button"
                        disabled={approvePosterMut.isPending}
                        onClick={() => approvePosterMut.mutate()}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-[4px] bg-[var(--cs-sev-ok)] text-white font-medium"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Approve & Publish Poster
                      </button>
                    )}
                  </>
                )}
                {posterDetailQ.data && (
                  <>
                    <button
                      type="button"
                      onClick={() =>
                        void downloadAuthorizedBlob(
                          `/api/v1/posters/${posterDetailQ.data!.poster.id}/export?format=svg`,
                          `cybersentinel-poster-${posterDetailQ.data!.poster.id}.svg`,
                        )
                      }
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white font-medium"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download SVG
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenRoute("Awareness Studio")}
                      className="text-[var(--cs-accent)] hover:underline font-medium"
                    >
                      Open Awareness Studio →
                    </button>
                  </>
                )}
              </div>

              {posterDetailQ.data && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                  <div className="lg:col-span-5 space-y-2 text-[12px]">
                    <div className="flex items-center gap-2">
                      <StatusBadge value={posterDetailQ.data.poster.status} />
                      <span className="text-[var(--cs-text-muted)] font-mono-tabular">
                        Generator: {posterDetailQ.data.poster.generated_by}
                      </span>
                    </div>
                    <div className="font-semibold text-[14px]">
                      {posterDetailQ.data.content.headline}
                    </div>
                    <p className="text-[var(--cs-text-muted)] m-0">
                      {posterDetailQ.data.content.what_happened}
                    </p>
                  </div>
                  <div className="lg:col-span-7 border border-[var(--cs-border)] rounded-[4px] bg-white p-3 overflow-auto max-h-[380px]">
                    <div
                      className="w-full"
                      dangerouslySetInnerHTML={{ __html: posterDetailQ.data.svg_markup }}
                    />
                  </div>
                </div>
              )}
            </div>
          )}
        </Panel>
      )}

      {/* STEP 9: FINAL REPORT */}
      {step === 9 && (
        <Panel
          title="Step 9 · Complete Incident Lifecycle & Factual Report"
          subtitle="Deterministic SHA-256 verifiable report grounded strictly in persisted database evidence"
          actions={
            reportDetailQ.data && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() =>
                    void downloadAuthorizedBlob(
                      `/api/v1/reports/${reportDetailQ.data!.id}/export?format=md`,
                      `cybersentinel-report-${reportDetailQ.data!.id}.md`,
                    )
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download Markdown
                </button>
                <button
                  type="button"
                  onClick={() =>
                    void downloadAuthorizedBlob(
                      `/api/v1/reports/${reportDetailQ.data!.id}/export?format=html`,
                      `cybersentinel-report-${reportDetailQ.data!.id}.html`,
                    )
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium"
                >
                  <Printer className="w-3.5 h-3.5" />
                  Export Print / PDF
                </button>
                <button
                  type="button"
                  onClick={() => onOpenRoute("Audit Log")}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium"
                >
                  <FileText className="w-3.5 h-3.5" />
                  Verify Audit Chain
                </button>
              </div>
            )
          }
        >
          {!reportDetailQ.data ? (
            <EmptyNotice message="No persisted report generated for this incident yet. Complete investigation & approval steps first." />
          ) : (
            <div className="space-y-3">
              <div className="text-[11px] font-mono-tabular text-[var(--cs-text-muted)]">
                Report ID: {reportDetailQ.data.id} · Facts SHA-256:{" "}
                {shortHex(reportDetailQ.data.facts_sha256, 20)}
              </div>
              <pre className="p-4 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] text-[12px] font-mono-tabular whitespace-pre-wrap overflow-x-auto max-h-[420px] overflow-y-auto">
                {reportDetailQ.data.narrative_md}
              </pre>
            </div>
          )}
        </Panel>
      )}

      {/* Bottom Stepper Navigation */}
      <div className="flex items-center justify-between pt-1">
        <button
          type="button"
          disabled={step <= 1}
          onClick={() => setStep((s) => Math.max(1, s - 1))}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[var(--cs-border)] bg-white text-[12px] font-medium disabled:opacity-40"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Previous Step
        </button>
        <span className="text-[12px] text-[var(--cs-text-muted)] font-mono-tabular">
          Step {step} of {DEMO_STEPS.length}
        </span>
        <button
          type="button"
          disabled={step >= DEMO_STEPS.length}
          onClick={() => setStep((s) => Math.min(DEMO_STEPS.length, s + 1))}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white text-[12px] font-medium disabled:opacity-40"
        >
          Next Step
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}

import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BookOpen,
  CheckCircle2,
  Download,
  Mail,
  Printer,
  Send,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

import { apiFetch, downloadAuthorizedBlob } from "../lib/api";
import type { IncidentSummary } from "../lib/types";
import {
  ApproveActionButton,
  EmptyNotice,
  ErrorNotice,
  Panel,
  StatusBadge,
  formatUtc,
} from "../components/UiPrimitives";

interface PosterContent {
  headline: string;
  what_happened: string;
  warning_signs: string[];
  do_list: string[];
  micro_action: string;
  contact: string;
}

interface PosterListItem {
  id: string;
  incident_id: string;
  template_id: string;
  audience: string;
  status: string;
  generated_by: string;
  headline: string;
  revision: number;
  updated_at: string;
  incident_title: string;
}

interface PosterDetailPayload {
  poster: {
    id: string;
    incident_id: string;
    template_id: string;
    audience: string;
    status: string;
    generated_by: string;
    revision: number;
    published_at: string | null;
    incident_title: string;
    incident_category: string;
    incident_severity: string;
  };
  content: PosterContent;
  safety_check: {
    passed?: boolean;
    flags?: string[];
    redactions?: string[];
  };
  svg_markup: string;
  approval: {
    id: string;
    status: string;
    expires_at: string;
  } | null;
  templates: Array<{ id: string; title: string; subtitle: string }>;
}

interface CampaignSummary {
  id: string;
  name: string;
  incident_id: string | null;
  status: string;
  distributed: number;
  viewed: number;
  acknowledged: number;
  median_time_to_acknowledge_s: number | null;
}

interface RecipientItem {
  id: string;
  display_name: string;
  role: string;
}

interface InboxItem {
  distribution_id: string;
  poster_id: string;
  template_id: string;
  content: PosterContent;
  revision: number;
  delivered_at: string;
  viewed_at: string | null;
  acknowledged_at: string | null;
  micro_action_choice: string | null;
}

interface AwarenessStudioProps {
  selectedIncidentId?: string;
  onOpenApprovals?: () => void;
}

export function AwarenessStudioPage({
  selectedIncidentId,
  onOpenApprovals,
}: AwarenessStudioProps) {
  const qc = useQueryClient();
  const [incidentId, setIncidentId] = useState<string>("");
  const [templateId, setTemplateId] = useState<string>("ransomware_alert");
  const [audience, setAudience] = useState<"all_staff" | "finance" | "it" | "general">(
    "all_staff",
  );
  const [topic, setTopic] = useState<
    | "ransomware"
    | "phishing"
    | "password_security"
    | "suspicious_attachments"
    | "backup_hygiene"
    | "general_awareness"
  >("ransomware");
  const [useAi, setUseAi] = useState(true);
  const [selectedPosterId, setSelectedPosterId] = useState<string | null>(null);
  const [draft, setDraft] = useState<PosterContent | null>(null);
  const [campaignName, setCampaignName] = useState("Lab Awareness Rollout");
  const [selectedCampaignId, setSelectedCampaignId] = useState<string | null>(null);
  const [selectedRecipientId, setSelectedRecipientId] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const incidentsQuery = useQuery({
    queryKey: ["incidents-for-awareness"],
    queryFn: () => apiFetch<{ items: IncidentSummary[] }>("/api/v1/incidents?limit=25"),
  });

  const postersQuery = useQuery({
    queryKey: ["posters"],
    queryFn: () => apiFetch<{ items: PosterListItem[] }>("/api/v1/posters?limit=50"),
  });

  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: () => apiFetch<{ items: CampaignSummary[] }>("/api/v1/campaigns"),
  });

  const recipientsQuery = useQuery({
    queryKey: ["recipients"],
    queryFn: () => apiFetch<{ items: RecipientItem[] }>("/api/v1/recipients"),
  });

  const incidents = incidentsQuery.data?.items ?? [];
  const posters = postersQuery.data?.items ?? [];
  const campaigns = campaignsQuery.data?.items ?? [];
  const recipients = recipientsQuery.data?.items ?? [];

  useEffect(() => {
    if (selectedIncidentId) {
      setIncidentId(selectedIncidentId);
    }
  }, [selectedIncidentId]);

  useEffect(() => {
    if (!incidentId && incidents.length > 0) {
      setIncidentId(incidents[0].id);
    }
  }, [incidents, incidentId]);

  useEffect(() => {
    if (!selectedPosterId && posters.length > 0) {
      setSelectedPosterId(posters[0].id);
    }
  }, [posters, selectedPosterId]);

  useEffect(() => {
    if (!selectedCampaignId && campaigns.length > 0) {
      setSelectedCampaignId(campaigns[0].id);
    }
  }, [campaigns, selectedCampaignId]);

  useEffect(() => {
    if (!selectedRecipientId && recipients.length > 0) {
      setSelectedRecipientId(recipients[0].id);
    }
  }, [recipients, selectedRecipientId]);

  const posterDetailQuery = useQuery({
    queryKey: ["poster-detail", selectedPosterId],
    queryFn: () => apiFetch<PosterDetailPayload>(`/api/v1/posters/${selectedPosterId}`),
    enabled: Boolean(selectedPosterId),
  });

  const inboxQuery = useQuery({
    queryKey: ["recipient-inbox", selectedRecipientId],
    queryFn: () =>
      apiFetch<{ items: InboxItem[]; distribution_mode: string }>(
        `/api/v1/inbox/${selectedRecipientId}`,
      ),
    enabled: Boolean(selectedRecipientId),
  });

  useEffect(() => {
    if (posterDetailQuery.data?.content) {
      setDraft(posterDetailQuery.data.content);
    }
  }, [posterDetailQuery.data]);

  const svgUrl = useMemo(() => {
    const markup = posterDetailQuery.data?.svg_markup;
    if (!markup) return null;
    const blob = new Blob([markup], { type: "image/svg+xml;charset=utf-8" });
    return URL.createObjectURL(blob);
  }, [posterDetailQuery.data?.svg_markup]);

  useEffect(() => {
    return () => {
      if (svgUrl) URL.revokeObjectURL(svgUrl);
    };
  }, [svgUrl]);

  const generateMutation = useMutation({
    mutationFn: () =>
      apiFetch<PosterDetailPayload & { generation_mode?: string }>("/api/v1/posters/generate", {
        method: "POST",
        body: JSON.stringify({
          incident_id: incidentId || null,
          template_id: templateId,
          audience,
          topic,
          use_ai: useAi,
        }),
      }),
    onSuccess: (res) => {
      setSelectedPosterId(res.poster.id);
      setBanner({
        kind: "ok",
        text: `Poster draft generated via ${res.generation_mode ?? res.poster.generated_by}.`,
      });
      void qc.invalidateQueries({ queryKey: ["posters"] });
      void qc.invalidateQueries({ queryKey: ["poster-detail", res.poster.id] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Poster generation failed.",
      });
    },
  });

  const saveEditMutation = useMutation({
    mutationFn: () => {
      if (!selectedPosterId || !draft) throw new Error("No poster draft selected.");
      return apiFetch<PosterDetailPayload>(`/api/v1/posters/${selectedPosterId}`, {
        method: "PATCH",
        body: JSON.stringify(draft),
      });
    },
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Poster revision r${res.poster.revision} saved and passed safety scanner.`,
      });
      void qc.invalidateQueries({ queryKey: ["posters"] });
      void qc.invalidateQueries({ queryKey: ["poster-detail", res.poster.id] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Save rejected by safety validation.",
      });
    },
  });

  const publishRequestMutation = useMutation({
    mutationFn: () => {
      if (!selectedPosterId) throw new Error("Select a poster first.");
      return apiFetch<{ approval_id: string }>(`/api/v1/posters/${selectedPosterId}/request-publish`, {
        method: "POST",
        body: JSON.stringify({ audience }),
      });
    },
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Publish approval ${res.approval_id.slice(0, 12)} created. Approve it on the Approvals page to publish.`,
      });
      void qc.invalidateQueries({ queryKey: ["posters"] });
      void qc.invalidateQueries({ queryKey: ["poster-detail", selectedPosterId] });
      void qc.invalidateQueries({ queryKey: ["approvals"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Failed to request publish approval.",
      });
    },
  });

  const distributeMutation = useMutation({
    mutationFn: async () => {
      if (!selectedPosterId) throw new Error("Select a published poster.");
      let campId = selectedCampaignId;
      if (!campId) {
        const created = await apiFetch<{ id: string }>("/api/v1/campaigns", {
          method: "POST",
          body: JSON.stringify({
            name: campaignName.trim() || "Security Awareness Campaign",
            incident_id: incidentId || null,
          }),
        });
        campId = created.id;
        setSelectedCampaignId(campId);
      }
      return apiFetch<{ delivered: number }>(
        `/api/v1/campaigns/${campId}/distribute`,
        {
          method: "POST",
          body: JSON.stringify({ poster_id: selectedPosterId }),
        },
      );
    },
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Delivered to ${res.delivered} simulated local lab recipient inboxes.`,
      });
      void qc.invalidateQueries({ queryKey: ["campaigns"] });
      void qc.invalidateQueries({ queryKey: ["recipient-inbox", selectedRecipientId] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Distribution failed (ensure poster is published).",
      });
    },
  });

  const ackMutation = useMutation({
    mutationFn: async ({ distId, choice }: { distId: string; choice: string }) => {
      await apiFetch(`/api/v1/distributions/${distId}/view`, { method: "POST" });
      return apiFetch(`/api/v1/distributions/${distId}/acknowledge`, {
        method: "POST",
        body: JSON.stringify({ micro_action_choice: choice }),
      });
    },
    onSuccess: () => {
      setBanner({ kind: "ok", text: "Recipient acknowledgement recorded." });
      void qc.invalidateQueries({ queryKey: ["campaigns"] });
      void qc.invalidateQueries({ queryKey: ["recipient-inbox", selectedRecipientId] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Failed to acknowledge poster.",
      });
    },
  });

  const posterDetail = posterDetailQuery.data;
  const isEditable =
    posterDetail?.poster.status === "draft" || posterDetail?.poster.status === "edited";

  return (
    <div className="space-y-5">
      <div className="bg-gradient-to-r from-[#f4f8fc] via-white to-[#eef5fb] border border-[var(--cs-border)] rounded-[4px] p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[var(--cs-accent)]">
            <BookOpen className="w-3.5 h-3.5" />
            Educate Pillar · Awareness Studio
          </div>
          <h2 className="text-[18px] font-semibold text-[var(--cs-text)] mt-0.5">
            Incident-Driven Security Poster & Campaign Studio
          </h2>
          <p className="text-[12px] text-[var(--cs-text-muted)]">
            Generate grounded awareness posters directly from verified incident findings, enforce
            PII/safety validation, obtain human publish approval, and export print-ready SVG or PDF.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Source incident"
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1.5 bg-white max-w-[240px]"
          >
            {incidents.length === 0 && <option value="">No incidents available</option>}
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.title} ({inc.severity})
              </option>
            ))}
          </select>
          <select
            aria-label="Poster template"
            value={templateId}
            onChange={(e) => setTemplateId(e.target.value)}
            className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1.5 bg-white"
          >
            <option value="ransomware_alert">Ransomware Alert</option>
            <option value="phishing_attachment">Phishing & Suspicious Files</option>
            <option value="password_security">Password Hygiene</option>
            <option value="backup_hygiene">Backup Hygiene</option>
          </select>
          <select
            aria-label="Target audience"
            value={audience}
            onChange={(e) =>
              setAudience(e.target.value as "all_staff" | "finance" | "it" | "general")
            }
            className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1.5 bg-white"
          >
            <option value="all_staff">All Staff</option>
            <option value="finance">Finance Team</option>
            <option value="it">IT Operations</option>
            <option value="general">General Audience</option>
          </select>
          <select
            aria-label="Awareness topic"
            value={topic}
            onChange={(e) =>
              setTopic(
                e.target.value as
                  | "ransomware"
                  | "phishing"
                  | "password_security"
                  | "suspicious_attachments"
                  | "backup_hygiene"
                  | "general_awareness",
              )
            }
            className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2.5 py-1.5 bg-white"
          >
            <option value="ransomware">Ransomware</option>
            <option value="phishing">Phishing</option>
            <option value="suspicious_attachments">Suspicious Attachments</option>
            <option value="password_security">Password Security</option>
            <option value="backup_hygiene">Backup Hygiene</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-[12px] px-2">
            <input
              type="checkbox"
              checked={useAi}
              onChange={(e) => setUseAi(e.target.checked)}
            />
            Gemini AI
          </label>
          <button
            type="button"
            disabled={!incidentId || generateMutation.isPending}
            onClick={() => generateMutation.mutate()}
            className="inline-flex items-center gap-1.5 text-[12px] font-medium px-3.5 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white hover:opacity-95 disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {generateMutation.isPending ? "Generating..." : "Generate Poster"}
          </button>
        </div>
      </div>

      {banner && (
        <div
          className={`px-3.5 py-2.5 rounded-[4px] border text-[13px] flex items-center justify-between gap-2 ${
            banner.kind === "ok"
              ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
              : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
          }`}
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{banner.text}</span>
          </div>
          {onOpenApprovals && banner.kind === "ok" && banner.text.includes("Approvals") && (
            <button
              type="button"
              onClick={onOpenApprovals}
              className="underline font-medium text-[12px]"
            >
              Open Approvals
            </button>
          )}
        </div>
      )}

      {postersQuery.isError && (
        <ErrorNotice
          message={
            postersQuery.error instanceof Error ? postersQuery.error.message : "Failed to load posters."
          }
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-3">
          <Panel title="Poster Drafts & Published" subtitle={`${posters.length} total`}>
            {posters.length === 0 ? (
              <EmptyNotice message="No posters generated yet. Select an incident above to create one." />
            ) : (
              <div className="divide-y divide-[var(--cs-border)] max-h-[600px] overflow-y-auto">
                {posters.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setSelectedPosterId(p.id)}
                    className={`w-full text-left px-3 py-2.5 transition-colors ${
                      selectedPosterId === p.id ? "bg-[#eef4fb]" : "hover:bg-[#f9fafb]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      <StatusBadge value={p.status} />
                      <span className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                        r{p.revision}
                      </span>
                    </div>
                    <div className="text-[12px] font-medium mt-1 line-clamp-2">{p.headline}</div>
                    <div className="text-[11px] text-[var(--cs-text-muted)] mt-1">
                      {p.audience} · {p.generated_by}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="lg:col-span-5">
          <Panel
            title="Live SVG Poster Preview"
            subtitle={
              posterDetail
                ? `Rev ${posterDetail.poster.revision} · ${posterDetail.poster.template_id}`
                : "Deterministic vector poster"
            }
            actions={
              posterDetail && (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() =>
                      void downloadAuthorizedBlob(
                        `/api/v1/posters/${posterDetail.poster.id}/export?format=svg`,
                        `cybersentinel-poster-${posterDetail.poster.id}.svg`,
                      )
                    }
                    className="inline-flex items-center gap-1 text-[11px] font-medium px-2 py-1 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa]"
                  >
                    <Download className="w-3 h-3" /> SVG
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void downloadAuthorizedBlob(
                        `/api/v1/posters/${posterDetail.poster.id}/export?format=html`,
                        `cybersentinel-poster-${posterDetail.poster.id}.html`,
                      )
                    }
                    className="inline-flex items-center gap-1 text-[11px] font-medium px-2 py-1 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa]"
                  >
                    <Printer className="w-3 h-3" /> Print HTML
                  </button>
                </div>
              )
            }
          >
            {!posterDetail || !svgUrl ? (
              <EmptyNotice message="Select or generate a poster to preview the SVG layout." />
            ) : (
              <div className="p-4 bg-[#f4f6f9] flex flex-col items-center">
                <img
                  src={svgUrl}
                  alt={posterDetail.content.headline}
                  className="w-full max-w-[460px] rounded shadow-sm border border-[var(--cs-border)] bg-white"
                />
                <div className="mt-3 w-full flex items-center justify-between text-[11px] text-[var(--cs-text-muted)]">
                  <span className="inline-flex items-center gap-1 text-[var(--cs-sev-ok)]">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Safety filter:{" "}
                    {posterDetail.safety_check.passed !== false ? "PASSED" : "FLAGGED"}
                  </span>
                  <span>
                    Approval:{" "}
                    {posterDetail.approval ? posterDetail.approval.status : "Not requested"}
                  </span>
                </div>
              </div>
            )}
          </Panel>
        </div>

        <div className="lg:col-span-4">
          <Panel
            title="Poster Editor & Publishing"
            subtitle={posterDetail ? `Status: ${posterDetail.poster.status}` : ""}
          >
            {!posterDetail || !draft ? (
              <EmptyNotice message="Select a poster to customize copy or request human approval." />
            ) : (
              <div className="p-4 space-y-3 text-[12px]">
                <div>
                  <label className="block font-medium mb-1">Headline</label>
                  <input
                    type="text"
                    disabled={!isEditable}
                    value={draft.headline}
                    onChange={(e) => setDraft({ ...draft, headline: e.target.value })}
                    className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">What Happened</label>
                  <textarea
                    rows={3}
                    disabled={!isEditable}
                    value={draft.what_happened}
                    onChange={(e) => setDraft({ ...draft, what_happened: e.target.value })}
                    className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">Warning Signs (one per line)</label>
                  <textarea
                    rows={3}
                    disabled={!isEditable}
                    value={draft.warning_signs.join("\n")}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        warning_signs: e.target.value
                          .split("\n")
                          .map((s) => s.trim())
                          .filter(Boolean),
                      })
                    }
                    className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">Protective Actions (Do List)</label>
                  <textarea
                    rows={3}
                    disabled={!isEditable}
                    value={draft.do_list.join("\n")}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        do_list: e.target.value
                          .split("\n")
                          .map((s) => s.trim())
                          .filter(Boolean),
                      })
                    }
                    className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                  />
                </div>
                <div className="grid grid-cols-1 gap-2">
                  <div>
                    <label className="block font-medium mb-1">Micro-Action Prompt</label>
                    <input
                      type="text"
                      disabled={!isEditable}
                      value={draft.micro_action}
                      onChange={(e) => setDraft({ ...draft, micro_action: e.target.value })}
                      className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                    />
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Security Contact</label>
                    <input
                      type="text"
                      disabled={!isEditable}
                      value={draft.contact}
                      onChange={(e) => setDraft({ ...draft, contact: e.target.value })}
                      className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white disabled:bg-[#f6f7f9]"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--cs-border)]">
                  {isEditable && (
                    <>
                      <button
                        type="button"
                        disabled={saveEditMutation.isPending}
                        onClick={() => saveEditMutation.mutate()}
                        className="px-3 py-1.5 rounded border border-[var(--cs-border)] bg-white hover:bg-[#f6f7f9] font-medium"
                      >
                        {saveEditMutation.isPending ? "Saving..." : "Save Revision"}
                      </button>
                      <button
                        type="button"
                        disabled={publishRequestMutation.isPending}
                        onClick={() => publishRequestMutation.mutate()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[var(--cs-accent)] text-white font-medium hover:opacity-95"
                      >
                        <Send className="w-3.5 h-3.5" />
                        {publishRequestMutation.isPending
                          ? "Requesting..."
                          : "Request Publish Approval"}
                      </button>
                    </>
                  )}
                  {posterDetail.poster.status === "pending_approval" &&
                    posterDetail.approval?.status === "pending" &&
                    onOpenApprovals && (
                      <ApproveActionButton
                        size="sm"
                        label="Review & Approve Publish"
                        onClick={onOpenApprovals}
                      />
                    )}
                  {posterDetail.poster.status === "published" && (
                    <button
                      type="button"
                      disabled={distributeMutation.isPending}
                      onClick={() => distributeMutation.mutate()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[#143758] bg-[#1f4e79] hover:bg-[#163a5a] text-white font-medium transition-colors"
                    >
                      <Mail className="w-3.5 h-3.5" />
                      {distributeMutation.isPending
                        ? "Distributing..."
                        : "Distribute to Simulated Inbox"}
                    </button>
                  )}
                </div>
              </div>
            )}
          </Panel>
        </div>
      </div>

      <Panel
        title="Simulated Local Distribution & Staff Inbox"
        subtitle="distribution_mode: local_simulated (classroom / lab demonstration recipients)"
        actions={
          <div className="flex items-center gap-2">
            {campaigns.length === 0 && (
              <input
                type="text"
                aria-label="Campaign name"
                value={campaignName}
                onChange={(e) => setCampaignName(e.target.value)}
                className="text-[12px] border border-[var(--cs-border)] rounded px-2 py-1 bg-white"
              />
            )}
            <select
              aria-label="Simulated recipient"
              value={selectedRecipientId ?? ""}
              onChange={(e) => setSelectedRecipientId(e.target.value)}
              className="text-[12px] border border-[var(--cs-border)] rounded px-2 py-1 bg-white"
            >
              {recipients.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.display_name} ({r.role})
                </option>
              ))}
            </select>
          </div>
        }
      >
        <div className="p-4 grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 space-y-2">
            <div className="text-[12px] font-semibold">Campaign Metrics</div>
            {campaigns.length === 0 ? (
              <EmptyNotice message="No awareness campaigns created yet. Publish a poster and click Distribute." />
            ) : (
              campaigns.map((c) => (
                <div
                  key={c.id}
                  onClick={() => setSelectedCampaignId(c.id)}
                  className={`p-3 border rounded-[4px] cursor-pointer text-[12px] ${
                    selectedCampaignId === c.id
                      ? "border-[var(--cs-accent)] bg-[#eef4fb]"
                      : "border-[var(--cs-border)] bg-white"
                  }`}
                >
                  <div className="flex items-center justify-between font-medium">
                    <span>{c.name}</span>
                    <StatusBadge value={c.status} />
                  </div>
                  <div className="mt-1.5 font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                    Delivered: {c.distributed} · Viewed: {c.viewed} · Acknowledged: {c.acknowledged}
                    {c.median_time_to_acknowledge_s !== null
                      ? ` · Median Ack: ${c.median_time_to_acknowledge_s}s`
                      : ""}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="lg:col-span-7 space-y-2">
            <div className="text-[12px] font-semibold">Selected Recipient Simulated Inbox</div>
            {(inboxQuery.data?.items ?? []).length === 0 ? (
              <EmptyNotice message="No posters delivered to this simulated recipient yet." />
            ) : (
              <div className="space-y-2">
                {inboxQuery.data?.items.map((item) => (
                  <div
                    key={item.distribution_id}
                    className="p-3 border border-[var(--cs-border)] rounded-[4px] bg-white flex flex-wrap items-center justify-between gap-3"
                  >
                    <div>
                      <div className="text-[13px] font-medium">{item.content.headline}</div>
                      <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">
                        {item.content.micro_action} · Delivered {formatUtc(item.delivered_at)}
                      </div>
                    </div>
                    {item.acknowledged_at ? (
                      <span className="text-[11px] font-medium px-2.5 py-1 rounded bg-[var(--cs-sev-ok-bg)] text-[var(--cs-sev-ok)]">
                        Acknowledged ({item.micro_action_choice ?? "confirmed"})
                      </span>
                    ) : (
                      <button
                        type="button"
                        disabled={ackMutation.isPending}
                        onClick={() =>
                          ackMutation.mutate({
                            distId: item.distribution_id,
                            choice: "Confirmed & understood",
                          })
                        }
                        className="text-[12px] font-medium px-3 py-1 rounded bg-[var(--cs-accent)] text-white hover:opacity-95"
                      >
                        Acknowledge Micro-Action
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </Panel>
    </div>
  );
}

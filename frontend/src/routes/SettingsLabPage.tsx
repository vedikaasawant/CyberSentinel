import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, FlaskConical, KeyRound, RotateCcw, Sliders } from "lucide-react";

import { apiFetch } from "../lib/api";
import { EmptyNotice, ErrorNotice, Panel, SeverityBadge, StatusBadge, shortHex } from "../components/UiPrimitives";

interface SettingsPayload {
  runtime: {
    cs_env: string;
    cs_bind_host: string;
    cs_port: number;
    cs_sandbox_root: string;
    lab_mode: boolean;
    agent_max_steps: number;
    agent_max_seconds: number;
    agent_max_tokens_in: number;
    daily_token_budget: number;
  };
  settings: Record<string, { value: unknown; updated_at: string; updated_by: string }>;
  secrets: Record<string, { configured: boolean; last4: string | null }>;
}

interface RuleItem {
  id: string;
  name: string;
  family?: string;
  severity_floor?: string;
  severity?: string;
  mitre_technique?: string | null;
  enabled: boolean;
  description?: string;
}

export function SettingsLabPage() {
  const qc = useQueryClient();
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const settingsQuery = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<SettingsPayload>("/api/v1/settings"),
  });

  const rulesQuery = useQuery({
    queryKey: ["rules"],
    queryFn: () => apiFetch<RuleItem[]>("/api/v1/rules"),
  });

  const agentStatusQuery = useQuery({
    queryKey: ["agent-status"],
    queryFn: () =>
      apiFetch<{
        analysis_mode: string;
        provider: string;
        model: string | null;
        configured?: boolean;
        circuit?: { state: string; opens_at?: string | null };
        circuit_breaker?: { state: string; failure_count?: number };
        tokens_today: number;
        budget_today?: number;
        daily_token_budget?: number;
      }>("/api/v1/agent/status"),
  });

  const updateSettingMutation = useMutation({
    mutationFn: ({ key, value }: { key: string; value: unknown }) =>
      apiFetch(`/api/v1/settings/${key}`, {
        method: "PUT",
        body: JSON.stringify({ value }),
      }),
    onSuccess: (_res, vars) => {
      setBanner({ kind: "ok", text: `Updated setting '${vars.key}'.` });
      void qc.invalidateQueries({ queryKey: ["settings"] });
      void qc.invalidateQueries({ queryKey: ["agent-status"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Failed to update setting.",
      });
    },
  });

  const simMutation = useMutation({
    mutationFn: (scenario_id: "S01" | "S02" | "S03" | "S08" | "undo") =>
      apiFetch<{ run_id: string; scenario_id: string; status: string }>(
        "/api/v1/lab/simulations",
        {
          method: "POST",
          body: JSON.stringify({ scenario_id }),
        },
      ),
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Lab scenario ${res.scenario_id} started against sandbox root (run ${shortHex(res.run_id, 10)}).`,
      });
      void qc.invalidateQueries({ queryKey: ["overview"] });
      void qc.invalidateQueries({ queryKey: ["incidents"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Simulation trigger failed.",
      });
    },
  });

  const cfg = settingsQuery.data;
  const currentMode = String(cfg?.settings.analysis_mode?.value ?? "auto");
  const currentProvider = String(cfg?.settings.llm_provider?.value ?? "gemini");

  return (
    <div className="space-y-5">
      {banner && (
        <div
          className={`px-3.5 py-2.5 rounded-[4px] border text-[13px] ${
            banner.kind === "ok"
              ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
              : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
          }`}
        >
          {banner.text}
        </div>
      )}

      {settingsQuery.isError && (
        <ErrorNotice
          message={
            settingsQuery.error instanceof Error
              ? settingsQuery.error.message
              : "Failed to load settings."
          }
        />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6">
          <Panel
            title="AI & Operational Controls"
            subtitle="Runtime settings persisted in SQLite with audit logging"
            actions={<Sliders className="w-4 h-4 text-[var(--cs-text-muted)]" />}
          >
            {!cfg ? (
              <EmptyNotice message="Loading runtime settings..." />
            ) : (
              <div className="p-4 space-y-4 text-[13px]">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[12px] font-medium mb-1">Analysis Mode</label>
                    <select
                      aria-label="Analysis mode"
                      value={currentMode}
                      onChange={(e) =>
                        updateSettingMutation.mutate({ key: "analysis_mode", value: e.target.value })
                      }
                      className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white text-[12px]"
                    >
                      <option value="auto">auto (AI with baseline fallback)</option>
                      <option value="agent">agent (AI required)</option>
                      <option value="baseline">baseline (deterministic only)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-[12px] font-medium mb-1">LLM Provider</label>
                    <select
                      aria-label="LLM provider"
                      value={currentProvider}
                      onChange={(e) =>
                        updateSettingMutation.mutate({ key: "llm_provider", value: e.target.value })
                      }
                      className="w-full border border-[var(--cs-border)] rounded px-2.5 py-1.5 bg-white text-[12px]"
                    >
                      <option value="gemini">gemini (Cloud Gemini Flash)</option>
                      <option value="ollama">ollama (Local fallback)</option>
                      <option value="none">none (Disabled)</option>
                    </select>
                  </div>
                </div>

                <div className="p-3 bg-[#f8fafc] border border-[var(--cs-border)] rounded text-[12px] space-y-1">
                  <div className="font-semibold">Bounded Execution Guardrails</div>
                  <div className="font-mono-tabular text-[var(--cs-text-muted)]">
                    Sandbox Root: {cfg.runtime.cs_sandbox_root}
                  </div>
                  <div className="font-mono-tabular text-[var(--cs-text-muted)]">
                    Agent Caps: {cfg.runtime?.agent_max_steps ?? 14} steps ·{" "}
                    {cfg.runtime?.agent_max_seconds ?? 120}s ·{" "}
                    {(cfg.runtime?.daily_token_budget ?? 0).toLocaleString()} daily tokens
                  </div>
                  {agentStatusQuery.data && (
                    <div className="font-mono-tabular text-[var(--cs-text-muted)]">
                      Circuit Breaker:{" "}
                      {agentStatusQuery.data.circuit?.state ??
                        agentStatusQuery.data.circuit_breaker?.state ??
                        "closed"}{" "}
                      · Model: {agentStatusQuery.data.model ?? "—"}
                    </div>
                  )}
                </div>

                <div>
                  <div className="text-[12px] font-semibold mb-2 flex items-center gap-1.5">
                    <KeyRound className="w-3.5 h-3.5" />
                    Credential Hygiene (Environment-Only, Masked)
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[12px]">
                    {Object.entries(cfg.secrets).map(([k, v]) => (
                      <div
                        key={k}
                        className="p-2 border border-[var(--cs-border)] rounded bg-white"
                      >
                        <div className="font-mono-tabular text-[11px] text-[var(--cs-text-muted)]">
                          {k}
                        </div>
                        <div className="mt-1 flex items-center justify-between">
                          <StatusBadge value={v.configured ? "configured" : "unconfigured"} />
                          <span className="font-mono-tabular text-[11px]">
                            {v.last4 ? `••••${v.last4}` : "—"}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </Panel>
        </div>

        <div className="lg:col-span-6">
          <Panel
            title="Synthetic Lab Simulations"
            subtitle={
              cfg?.runtime.lab_mode
                ? "LAB_MODE enabled — runs exclusively inside CS_SANDBOX_ROOT"
                : "Disabled (set LAB_MODE=true to enable demo attack triggers)"
            }
            actions={<FlaskConical className="w-4 h-4 text-[var(--cs-accent)]" />}
          >
            <div className="p-4 space-y-3 text-[12px]">
              {!cfg?.runtime.lab_mode && (
                <div className="p-2.5 bg-[var(--cs-sev-medium-bg)] border border-[#eed49f] text-[var(--cs-sev-medium)] rounded flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  Lab simulations are blocked unless `LAB_MODE=true` is configured in `.env`.
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <button
                  type="button"
                  disabled={!cfg?.runtime.lab_mode || simMutation.isPending}
                  onClick={() => simMutation.mutate("S01")}
                  className="text-left p-3 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa] disabled:opacity-50"
                >
                  <div className="font-semibold text-[var(--cs-sev-critical)]">
                    S01 · Ransomware Spike
                  </div>
                  <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">
                    Synthetic high-entropy encryption + `.locked` renames + ransom note in sandbox
                  </div>
                </button>
                <button
                  type="button"
                  disabled={!cfg?.runtime.lab_mode || simMutation.isPending}
                  onClick={() => simMutation.mutate("S02")}
                  className="text-left p-3 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa] disabled:opacity-50"
                >
                  <div className="font-semibold text-[var(--cs-sev-high)]">
                    S02 · Suspicious Mass Rename
                  </div>
                  <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">
                    Simulates rapid extension mutation across synthetic financial documents
                  </div>
                </button>
                <button
                  type="button"
                  disabled={!cfg?.runtime.lab_mode || simMutation.isPending}
                  onClick={() => simMutation.mutate("S03")}
                  className="text-left p-3 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa] disabled:opacity-50"
                >
                  <div className="font-semibold text-[var(--cs-sev-ok)]">
                    S03 · Benign Office Activity
                  </div>
                  <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">
                    Low-entropy safe document edits to verify zero false-positive recovery
                  </div>
                </button>
                <button
                  type="button"
                  disabled={!cfg?.runtime.lab_mode || simMutation.isPending}
                  onClick={() => simMutation.mutate("S08")}
                  className="text-left p-3 border border-[var(--cs-border)] rounded bg-white hover:bg-[#f6f8fa] disabled:opacity-50"
                >
                  <div className="font-semibold text-[var(--cs-sev-medium)]">
                    S08 · Staging Archive Burst
                  </div>
                  <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">
                    Simulates sensitive file read burst followed by local staging archive
                  </div>
                </button>
              </div>

              <div className="pt-2 border-t border-[var(--cs-border)]">
                <button
                  type="button"
                  disabled={!cfg?.runtime.lab_mode || simMutation.isPending}
                  onClick={() => simMutation.mutate("undo")}
                  className="inline-flex items-center gap-1.5 text-[12px] font-medium px-3 py-1.5 rounded border border-[var(--cs-border)] bg-white hover:bg-[#f6f7f9] disabled:opacity-50"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Restore Clean Sandbox Fixtures
                </button>
              </div>
            </div>
          </Panel>
        </div>
      </div>

      <Panel
        title="Detection Rules Engine (R1–R8)"
        subtitle="Deterministic endpoint rules generating evidence-backed incidents"
      >
        {(rulesQuery.data ?? []).length === 0 ? (
          <EmptyNotice message="No detection rules loaded." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[12px]">
              <thead>
                <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase tracking-wider text-[var(--cs-text-muted)] bg-[#f9fafb]">
                  <th className="py-2 px-4 font-medium">Rule ID</th>
                  <th className="py-2 px-3 font-medium">Name</th>
                  <th className="py-2 px-3 font-medium">Severity</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--cs-border)]">
                {(rulesQuery.data ?? []).map((rule) => (
                  <tr key={rule.id}>
                    <td className="py-2 px-4 font-mono-tabular font-semibold">{rule.id}</td>
                    <td className="py-2 px-3 font-medium">{rule.name}</td>
                    <td className="py-2 px-3">
                      <SeverityBadge severity={rule.severity_floor ?? rule.severity ?? "info"} />
                    </td>
                    <td className="py-2 px-3">
                      <StatusBadge value={rule.enabled ? "enabled" : "disabled"} />
                    </td>
                    <td className="py-2 px-3 text-[var(--cs-text-muted)]">
                      {rule.description ??
                        [rule.family, rule.mitre_technique].filter(Boolean).join(" · ") ??
                        "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

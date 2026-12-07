import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../lib/api";
import {
  EmptyNotice,
  ErrorNotice,
  Panel,
  StatusBadge,
  UntrustedText,
  formatUtc,
  shortHex,
} from "../components/UiPrimitives";

interface EndpointItem {
  id: string;
  hostname: string;
  os: string | null;
  collector_version: string | null;
  status: string;
  heartbeat_interval_s: number;
  last_heartbeat_at: string | null;
  last_seq: number;
  criticality: string;
}

export function EndpointsPage() {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string>("");
  const [tab, setTab] = useState<"telemetry" | "processes" | "files" | "heartbeats">("telemetry");

  const epsQ = useQuery({
    queryKey: ["endpoints"],
    queryFn: () => apiFetch<{ items: EndpointItem[] }>("/api/v1/endpoints"),
    refetchInterval: 6000,
  });

  const endpoints = epsQ.data?.items || [];
  const activeId = selectedId || endpoints[0]?.id || "";

  const detailQ = useQuery({
    queryKey: ["endpoint", activeId],
    enabled: Boolean(activeId),
    queryFn: () =>
      apiFetch<{
        endpoint: EndpointItem & { sandbox_root: string };
        scopes: Array<{ id: string; rel_path: string; label: string; backup_enabled: boolean }>;
      }>(`/api/v1/endpoints/${activeId}`),
  });

  const activeScopeId = detailQ.data?.scopes[0]?.id || "";

  const telemetryQ = useQuery({
    queryKey: ["ep-telemetry", activeId],
    enabled: Boolean(activeId),
    queryFn: () =>
      apiFetch<{
        items: Array<{
          id: number;
          seq: number;
          ts: string;
          type: string;
          payload: Record<string, unknown>;
          tainted: boolean;
        }>;
      }>(`/api/v1/endpoints/${activeId}/telemetry?limit=40`),
  });

  const procQ = useQuery({
    queryKey: ["ep-procs", activeId],
    enabled: Boolean(activeId),
    queryFn: () =>
      apiFetch<{
        items: Array<{
          event_id: number;
          pid: number | null;
          name_untrusted: string;
          cmdline_untrusted: string;
          parent_untrusted: string;
          started_at: string;
          tainted: boolean;
        }>;
      }>(`/api/v1/endpoints/${activeId}/processes?limit=40`),
  });

  const hbQ = useQuery({
    queryKey: ["ep-hb", activeId],
    enabled: Boolean(activeId),
    queryFn: () =>
      apiFetch<{
        series: Array<{ seq: number; ts: string; received_at: string }>;
        gaps: Array<{ detection_id: string; ts: string; severity: string; summary: string }>;
      }>(`/api/v1/endpoints/${activeId}/heartbeats`),
  });

  const filesQ = useQuery({
    queryKey: ["scope-files", activeScopeId],
    enabled: Boolean(activeScopeId),
    queryFn: () =>
      apiFetch<{
        items: Array<{
          file_id: string;
          rel_path_untrusted: string;
          sha256: string;
          entropy: number;
          ftype: string;
          state?: string;
          last_verified_at?: string | null;
        }>;
      }>(`/api/v1/scopes/${activeScopeId}/files?limit=100`),
  });

  const scanMut = useMutation({
    mutationFn: (scopeId: string) =>
      apiFetch(`/api/v1/scopes/${scopeId}/baseline`, { method: "POST" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["scope-files", activeScopeId] });
    },
  });

  if (epsQ.isLoading) return <div className="text-[13px] text-[var(--cs-text-muted)]">Loading endpoints...</div>;
  if (epsQ.error) return <ErrorNotice message={(epsQ.error as Error).message} />;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h1 className="text-[18px] font-semibold m-0">Endpoint Detection & Monitoring</h1>
          <p className="text-[12px] text-[var(--cs-text-muted)] m-0">
            User-mode watchdog monitoring inside the authorized synthetic sandbox. Process polling reflects temporal window context only, never kernel PID attribution.
          </p>
        </div>
        {activeScopeId ? (
          <button
            type="button"
            disabled={scanMut.isPending}
            onClick={() => scanMut.mutate(activeScopeId)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] font-medium bg-[var(--cs-accent)] text-white rounded-[4px] border-0 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            {scanMut.isPending ? "Scanning..." : "Scan Scope Baseline"}
          </button>
        ) : null}
      </div>

      {endpoints.length === 0 ? (
        <EmptyNotice message="No endpoints registered yet. Start the collector process to stream heartbeats and telemetry." />
      ) : (
        <>
          <Panel title="Monitored Endpoints">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                    <th className="py-2 pr-3">Hostname</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">OS / Collector</th>
                    <th className="py-2 pr-3">Last Sequence</th>
                    <th className="py-2 pr-3">Last Heartbeat</th>
                    <th className="py-2">Protected Sandbox</th>
                  </tr>
                </thead>
                <tbody>
                  {endpoints.map((ep) => (
                    <tr
                      key={ep.id}
                      onClick={() => setSelectedId(ep.id)}
                      className={`border-b border-[var(--cs-border)] last:border-b-0 cursor-pointer ${
                        ep.id === activeId ? "bg-[#eef3f8]" : "hover:bg-[#f8fafc]"
                      }`}
                    >
                      <td className="py-2 pr-3 font-medium">{ep.hostname}</td>
                      <td className="py-2 pr-3">
                        <StatusBadge status={ep.status} />
                      </td>
                      <td className="py-2 pr-3 text-[12px]">
                        {ep.os || "—"} / {ep.collector_version || "—"}
                      </td>
                      <td className="py-2 pr-3 font-mono-tabular">#{ep.last_seq}</td>
                      <td className="py-2 pr-3 font-mono-tabular text-[12px]">
                        {formatUtc(ep.last_heartbeat_at)}
                      </td>
                      <td className="py-2 font-mono-tabular text-[12px] text-[var(--cs-text-muted)]">
                        {detailQ.data?.endpoint.id === ep.id ? detailQ.data.endpoint.sandbox_root : ep.id}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel
            title="Endpoint Telemetry & Scope Inspection"
            right={
              <div className="flex gap-1">
                {(
                  [
                    ["telemetry", "Recent Events"],
                    ["processes", "Process Observations"],
                    ["files", "Baseline Files"],
                    ["heartbeats", "Heartbeats & Gaps"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setTab(key)}
                    className={`px-2.5 py-1 text-[12px] rounded-[4px] border cursor-pointer ${
                      tab === key
                        ? "bg-[var(--cs-accent)] text-white border-[var(--cs-accent)]"
                        : "bg-white text-[var(--cs-text-muted)] border-[var(--cs-border)]"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            }
          >
            {tab === "telemetry" && (
              <div className="overflow-x-auto">
                {(telemetryQ.data?.items || []).length === 0 ? (
                  <EmptyNotice message="No telemetry events recorded for this endpoint." />
                ) : (
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead>
                      <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                        <th className="py-1.5 pr-3">Seq</th>
                        <th className="py-1.5 pr-3">Type</th>
                        <th className="py-1.5 pr-3">Target / Summary (Untrusted)</th>
                        <th className="py-1.5">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(telemetryQ.data?.items || []).map((ev) => {
                        const payload = ev.payload ?? {};
                        const relPath =
                          (payload.rel_path_untrusted as string | undefined) ||
                          (payload.rel_path as string | undefined) ||
                          (payload.status as string | undefined) ||
                          shortHex(JSON.stringify(payload), 90);
                        return (
                          <tr key={ev.id} className="border-b border-[var(--cs-border)] last:border-b-0">
                            <td className="py-1.5 pr-3 font-mono-tabular">#{ev.seq}</td>
                            <td className="py-1.5 pr-3 font-mono-tabular">{ev.type}</td>
                            <td className="py-1.5 pr-3">
                              <UntrustedText text={relPath} tainted={ev.tainted} />
                            </td>
                            <td className="py-1.5 font-mono-tabular text-[var(--cs-text-muted)]">
                              {formatUtc(ev.ts)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {tab === "processes" && (
              <div className="space-y-3">
                <div className="text-[12px] px-3 py-2 bg-[#f8fafc] border border-[var(--cs-border)] rounded-[4px] text-[var(--cs-text-muted)]">
                  Limitation notice: User-mode <code className="font-mono-tabular">psutil</code> polling captures concurrent process launches near the window only; it does not provide kernel-level file-to-PID attribution.
                </div>
                {(procQ.data?.items || []).length === 0 ? (
                  <EmptyNotice message="No process_start observations captured yet." />
                ) : (
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead>
                      <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                        <th className="py-1.5 pr-3">PID</th>
                        <th className="py-1.5 pr-3">Process Name</th>
                        <th className="py-1.5 pr-3">Command Excerpt</th>
                        <th className="py-1.5">Observed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(procQ.data?.items || []).map((p) => (
                        <tr key={p.event_id} className="border-b border-[var(--cs-border)] last:border-b-0">
                          <td className="py-1.5 pr-3 font-mono-tabular">{p.pid ?? "—"}</td>
                          <td className="py-1.5 pr-3">
                            <UntrustedText text={p.name_untrusted} tainted={p.tainted} />
                          </td>
                          <td className="py-1.5 pr-3">
                            <UntrustedText text={p.cmdline_untrusted} tainted={p.tainted} />
                          </td>
                          <td className="py-1.5 font-mono-tabular text-[var(--cs-text-muted)]">
                            {formatUtc(p.started_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {tab === "files" && (
              <div className="overflow-x-auto">
                {(filesQ.data?.items || []).length === 0 ? (
                  <EmptyNotice message="No baseline files indexed yet." />
                ) : (
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead>
                      <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase text-[var(--cs-text-muted)]">
                        <th className="py-1.5 pr-3">Path (Untrusted)</th>
                        <th className="py-1.5 pr-3">Type</th>
                        <th className="py-1.5 pr-3">Entropy</th>
                        <th className="py-1.5 pr-3">State</th>
                        <th className="py-1.5">SHA-256 Prefix</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(filesQ.data?.items || []).map((f) => (
                        <tr key={f.file_id} className="border-b border-[var(--cs-border)] last:border-b-0">
                          <td className="py-1.5 pr-3">
                            <UntrustedText text={f.rel_path_untrusted} />
                          </td>
                          <td className="py-1.5 pr-3 font-mono-tabular">{f.ftype}</td>
                          <td className="py-1.5 pr-3 font-mono-tabular">
                            {typeof f.entropy === "number" ? f.entropy.toFixed(2) : "—"}
                          </td>
                          <td className="py-1.5 pr-3">
                            <StatusBadge
                              status={f.state ?? (f.last_verified_at ? "verified" : "ok")}
                            />
                          </td>
                          <td className="py-1.5 font-mono-tabular text-[var(--cs-text-muted)]">
                            {shortHex(f.sha256, 16)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {tab === "heartbeats" && (
              <div className="space-y-3">
                <div className="text-[12px] text-[var(--cs-text-muted)]">
                  Recent heartbeats recorded:{" "}
                  <strong className="font-mono-tabular text-[var(--cs-text)]">
                    {(hbQ.data?.series || []).length}
                  </strong>{" "}
                  | Detected R7 gaps:{" "}
                  <strong className="font-mono-tabular text-[var(--cs-text)]">
                    {(hbQ.data?.gaps || []).length}
                  </strong>
                </div>
                {(hbQ.data?.gaps || []).length > 0 ? (
                  <ul className="divide-y divide-[var(--cs-border)] text-[12px] m-0 p-0 list-none">
                    {(hbQ.data?.gaps || []).map((g) => (
                      <li key={g.detection_id} className="py-2 flex justify-between">
                        <span>{g.summary}</span>
                        <span className="font-mono-tabular text-[var(--cs-text-muted)]">
                          {formatUtc(g.ts)}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <EmptyNotice message="No collector silence gaps detected." />
                )}
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}

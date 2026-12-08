import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, CheckCircle2, Play, Search, ShieldAlert, ShieldCheck } from "lucide-react";

import { apiFetch } from "../lib/api";
import {
  EmptyNotice,
  ErrorNotice,
  MetricTile,
  Panel,
  StatusBadge,
  formatBytes,
  formatUtc,
  shortHex,
} from "../components/UiPrimitives";

interface SnapshotRow {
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

interface EndpointItem {
  id: string;
  hostname: string;
  status: string;
}

interface EndpointDetail {
  endpoint: EndpointItem;
  scopes: Array<{
    id: string;
    rel_path: string;
    label: string;
    criticality: string;
    backup_enabled: boolean;
  }>;
}

interface SnapshotDetail {
  snapshot: {
    id: string;
    scope_id: string;
    status: string;
    integrity_status: string;
    file_count: number;
    total_bytes: number;
    manifest_sha256: string;
    prev_manifest_sha256: string | null;
    completed_at: string | null;
    last_verified_at: string | null;
    repo_rel_dir: string;
    immutability_note: string;
  };
  verifications: Array<{
    id: string;
    depth: string;
    result: string;
    details: Record<string, unknown> | null;
    started_at: string;
    finished_at: string;
  }>;
}

interface SnapshotFile {
  file_id?: string;
  rel_path_untrusted?: string;
  rel_path?: string;
  size_bytes: number;
  sha256?: string;
  blob_sha256?: string;
  object_rel_path?: string;
  mtime?: string;
}

const VERIFIED_INTEGRITY_STATUSES = new Set(["metadata_ok", "sampled_ok", "full_ok"]);

interface SnapshotsListResponse {
  items: SnapshotRow[];
  total: number;
  total_all?: number;
  verified_total?: number;
  limit?: number;
  offset?: number;
  has_more?: boolean;
  next_offset?: number | null;
}

const SNAPSHOT_PAGE_SIZE = 50;

export function BackupsPage({
  selectedSnapshotId: initialSnapshotId,
  onOpenIncidents,
  onOpenDemo,
}: {
  selectedSnapshotId?: string;
  onOpenIncidents?: () => void;
  onOpenDemo?: () => void;
} = {}) {
  const qc = useQueryClient();
  const [selectedSnapshotId, setSelectedSnapshotId] = useState<string | null>(
    initialSnapshotId || null,
  );
  const [selectedScopeId, setSelectedScopeId] = useState<string>("");
  const [verifyDepth, setVerifyDepth] = useState<"metadata" | "sampled" | "full">("full");
  const [offset, setOffset] = useState<number>(0);
  const [integrityFilter, setIntegrityFilter] = useState<"all" | "verified" | "unverified" | "failed">(
    "all",
  );
  const [beforeFilter, setBeforeFilter] = useState<string>("");
  const [searchText, setSearchText] = useState<string>("");
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  useEffect(() => {
    if (initialSnapshotId) {
      setSelectedSnapshotId(initialSnapshotId);
    }
  }, [initialSnapshotId]);

  const snapshotsQuery = useQuery({
    queryKey: ["snapshots", offset, integrityFilter, beforeFilter, searchText],
    queryFn: () => {
      const qs = new URLSearchParams({
        limit: String(SNAPSHOT_PAGE_SIZE),
        offset: String(offset),
        integrity: integrityFilter,
      });
      if (beforeFilter.trim()) {
        qs.set("before", beforeFilter.trim());
      }
      if (searchText.trim()) {
        qs.set("search", searchText.trim());
      }
      return apiFetch<SnapshotsListResponse>(`/api/v1/snapshots?${qs.toString()}`);
    },
  });

  const endpointsQuery = useQuery({
    queryKey: ["endpoints"],
    queryFn: () => apiFetch<{ items: EndpointItem[] }>("/api/v1/endpoints"),
  });

  const firstEndpointId = endpointsQuery.data?.items[0]?.id ?? null;
  const endpointDetailQuery = useQuery({
    queryKey: ["endpoint-detail", firstEndpointId],
    queryFn: () => apiFetch<EndpointDetail>(`/api/v1/endpoints/${firstEndpointId}`),
    enabled: Boolean(firstEndpointId),
  });

  const scheduleQuery = useQuery({
    queryKey: ["backup-schedule"],
    queryFn: () => apiFetch<{ interval_s: number; enabled: boolean }>("/api/v1/backup/schedule"),
  });

  const snapshots = snapshotsQuery.data?.items ?? [];
  const scopes = endpointDetailQuery.data?.scopes ?? [];

  useEffect(() => {
    if (!selectedSnapshotId && snapshots.length > 0) {
      setSelectedSnapshotId(snapshots[0].id);
    }
  }, [snapshots, selectedSnapshotId]);

  useEffect(() => {
    if (!selectedScopeId && scopes.length > 0) {
      setSelectedScopeId(scopes[0].id);
    }
  }, [scopes, selectedScopeId]);

  const detailQuery = useQuery({
    queryKey: ["snapshot-detail", selectedSnapshotId],
    queryFn: () => apiFetch<SnapshotDetail>(`/api/v1/snapshots/${selectedSnapshotId}`),
    enabled: Boolean(selectedSnapshotId),
  });

  const filesQuery = useQuery({
    queryKey: ["snapshot-files", selectedSnapshotId],
    queryFn: () =>
      apiFetch<{ items: SnapshotFile[] }>(`/api/v1/snapshots/${selectedSnapshotId}/files?limit=200`),
    enabled: Boolean(selectedSnapshotId),
  });

  const backupMutation = useMutation({
    mutationFn: async (scopeId: string) =>
      apiFetch<{ snapshot_id: string; file_count: number; total_bytes: number }>(
        `/api/v1/scopes/${scopeId}/backups`,
        { method: "POST" },
      ),
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Snapshot ${res.snapshot_id.slice(0, 12)} completed (${res.file_count} files, ${formatBytes(res.total_bytes)}).`,
      });
      setSelectedSnapshotId(res.snapshot_id);
      void qc.invalidateQueries({ queryKey: ["snapshots"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Manual backup failed.",
      });
    },
  });

  const verifyMutation = useMutation({
    mutationFn: async ({ id, depth }: { id: string; depth: "metadata" | "sampled" | "full" }) =>
      apiFetch<{ result: string; integrity_status: string; files_checked: number }>(
        `/api/v1/snapshots/${id}/verify`,
        {
          method: "POST",
          body: JSON.stringify({ depth }),
        },
      ),
    onSuccess: (res) => {
      setBanner({
        kind: "ok",
        text: `Verification completed: ${res.result} (${res.files_checked} files verified, status=${res.integrity_status}).`,
      });
      void qc.invalidateQueries({ queryKey: ["snapshots"] });
      void qc.invalidateQueries({ queryKey: ["snapshot-detail", selectedSnapshotId] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Verification failed.",
      });
    },
  });

  const totalAll = snapshotsQuery.data?.total_all ?? snapshotsQuery.data?.total ?? snapshots.length;
  const filteredTotal = snapshotsQuery.data?.total ?? snapshots.length;
  const pageVerifiedCount = snapshots.filter((s) =>
    VERIFIED_INTEGRITY_STATUSES.has(s.integrity_status),
  ).length;
  const verifiedTotal = snapshotsQuery.data?.verified_total ?? pageVerifiedCount;
  const hasMore =
    snapshotsQuery.data?.has_more ?? offset + snapshots.length < filteredTotal;
  const latest = snapshots[0] ?? null;
  const activeSnap = detailQuery.data?.snapshot;

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricTile
          label="Total Snapshots"
          value={String(totalAll)}
          sublabel="Content-addressed SHA-256"
          icon={<Archive className="w-4 h-4" />}
        />
        <MetricTile
          label="Integrity Verified"
          value={`${verifiedTotal}/${totalAll || 0}`}
          sublabel="Verified metadata, sampled, or full SHA-256"
          icon={<ShieldCheck className="w-4 h-4 text-[var(--cs-sev-ok)]" />}
        />
        <MetricTile
          label="Latest Protected Size"
          value={latest ? formatBytes(latest.total_bytes) : "—"}
          sublabel={latest ? `${latest.file_count} files in manifest` : "No backup yet"}
        />
        <MetricTile
          label="Scheduled Interval"
          value={scheduleQuery.data ? `${scheduleQuery.data.interval_s}s` : "—"}
          sublabel={scheduleQuery.data?.enabled ? "Scheduler enabled" : "Manual / paused"}
        />
      </div>

      {banner && (
        <div
          className={`px-3.5 py-2.5 rounded-[4px] border text-[13px] flex items-center gap-2 ${
            banner.kind === "ok"
              ? "bg-[var(--cs-sev-ok-bg)] border-[#b7e1cd] text-[var(--cs-sev-ok)]"
              : "bg-[var(--cs-sev-critical-bg)] border-[#f3c2be] text-[var(--cs-sev-critical)]"
          }`}
        >
          {banner.kind === "ok" ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 shrink-0" />
          )}
          <span>{banner.text}</span>
        </div>
      )}

      {snapshotsQuery.isError && (
        <ErrorNotice
          message={
            snapshotsQuery.error instanceof Error
              ? snapshotsQuery.error.message
              : "Failed to load snapshots."
          }
        />
      )}

      <Panel
        title="Backup Snapshots"
        subtitle="SHA-256 content-addressed repository scoped strictly to protected lab paths"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {scopes.length > 0 && (
              <select
                aria-label="Protected scope"
                value={selectedScopeId}
                onChange={(e) => setSelectedScopeId(e.target.value)}
                className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2 py-1 bg-white"
              >
                {scopes.map((sc) => (
                  <option key={sc.id} value={sc.id}>
                    {sc.label} ({sc.rel_path})
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              disabled={!selectedScopeId || backupMutation.isPending}
              onClick={() => selectedScopeId && backupMutation.mutate(selectedScopeId)}
              className="inline-flex items-center gap-1.5 text-[12px] font-medium px-3 py-1.5 rounded-[4px] bg-[var(--cs-accent)] text-white hover:opacity-95 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {backupMutation.isPending ? "Backing up..." : "Run Backup Now"}
            </button>
          </div>
        }
      >
        <div className="px-4 py-2 bg-[#f8fafc] border-b border-[var(--cs-border)] flex flex-wrap items-center justify-between gap-2 text-[12px] text-[var(--cs-text-muted)]">
          <span>
            Repository Model: Tamper-evident SHA-256 content-addressed backups inside the sandbox
            repository. Verify integrity before relying on a snapshot for incident recovery.
          </span>
          <div className="flex items-center gap-2 shrink-0">
            {onOpenIncidents && (
              <button
                type="button"
                onClick={onOpenIncidents}
                className="text-[12px] font-medium text-[var(--cs-accent)] hover:underline"
              >
                View Incidents →
              </button>
            )}
            {onOpenDemo && (
              <button
                type="button"
                onClick={onOpenDemo}
                className="text-[12px] font-medium px-2 py-0.5 border border-[var(--cs-border)] rounded bg-white text-[var(--cs-text)] hover:bg-[#eef4fb]"
              >
                Guided Demo
              </button>
            )}
          </div>
        </div>
        <div className="px-4 py-2.5 bg-white border-b border-[var(--cs-border)] flex flex-wrap items-center justify-between gap-2 text-[12px]">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--cs-text-muted)] absolute left-2 top-1.5" />
              <input
                type="text"
                aria-label="Search snapshots"
                value={searchText}
                onChange={(e) => {
                  setOffset(0);
                  setSearchText(e.target.value);
                }}
                placeholder="Search ID, scope, or date..."
                className="w-52 pl-7 pr-2 py-1 text-[12px] border border-[var(--cs-border)] rounded-[4px] bg-white"
              />
            </div>
            <select
              aria-label="Filter integrity status"
              value={integrityFilter}
              onChange={(e) => {
                setOffset(0);
                setIntegrityFilter(
                  e.target.value as "all" | "verified" | "unverified" | "failed",
                );
              }}
              className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2 py-1 bg-white"
            >
              <option value="all">All integrity states</option>
              <option value="verified">Verified only</option>
              <option value="unverified">Unverified only</option>
              <option value="failed">Failed only</option>
            </select>
            <input
              type="text"
              aria-label="Before UTC timestamp"
              value={beforeFilter}
              onChange={(e) => {
                setOffset(0);
                setBeforeFilter(e.target.value);
              }}
              placeholder="Before UTC (e.g. 2026-12-07T16:23:43Z)"
              className="w-60 text-[12px] font-mono-tabular border border-[var(--cs-border)] rounded-[4px] px-2 py-1 bg-white"
            />
            {(beforeFilter || searchText || integrityFilter !== "all" || offset > 0) && (
              <button
                type="button"
                onClick={() => {
                  setOffset(0);
                  setIntegrityFilter("all");
                  setBeforeFilter("");
                  setSearchText("");
                }}
                className="text-[12px] px-2 py-1 border border-[var(--cs-border)] rounded-[4px] bg-white hover:bg-[#f8fafc]"
              >
                Reset filters
              </button>
            )}
          </div>
          <div className="flex items-center gap-2 text-[var(--cs-text-muted)] font-mono-tabular">
            <span>
              {filteredTotal === 0
                ? "0 snapshots"
                : `Showing ${offset + 1}–${offset + snapshots.length} of ${filteredTotal}`}
            </span>
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset((o) => Math.max(0, o - SNAPSHOT_PAGE_SIZE))}
              className="px-2.5 py-1 border border-[var(--cs-border)] rounded-[4px] bg-white text-[var(--cs-text)] disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={!hasMore}
              onClick={() => setOffset((o) => o + SNAPSHOT_PAGE_SIZE)}
              className="px-2.5 py-1 border border-[var(--cs-border)] rounded-[4px] bg-white text-[var(--cs-text)] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
        {snapshots.length === 0 ? (
          <EmptyNotice message="No backup snapshots match the current filter." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-[var(--cs-border)] text-[11px] uppercase tracking-wider text-[var(--cs-text-muted)] bg-[#f9fafb]">
                  <th className="py-2 px-4 font-medium">Snapshot</th>
                  <th className="py-2 px-3 font-medium">Scope</th>
                  <th className="py-2 px-3 font-medium">Status</th>
                  <th className="py-2 px-3 font-medium">Integrity</th>
                  <th className="py-2 px-3 font-medium">Files / Size</th>
                  <th className="py-2 px-3 font-medium">Completed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--cs-border)]">
                {snapshots.map((snap) => (
                  <tr
                    key={snap.id}
                    onClick={() => setSelectedSnapshotId(snap.id)}
                    className={`cursor-pointer transition-colors ${
                      selectedSnapshotId === snap.id ? "bg-[#eef4fb]" : "hover:bg-[#f9fafb]"
                    }`}
                  >
                    <td className="py-2 px-4 font-mono-tabular font-medium text-[var(--cs-accent)]">
                      {shortHex(snap.id, 14)}
                    </td>
                    <td className="py-2 px-3">{snap.scope_label}</td>
                    <td className="py-2 px-3">
                      <StatusBadge value={snap.status} />
                    </td>
                    <td className="py-2 px-3">
                      <StatusBadge value={snap.integrity_status} />
                    </td>
                    <td className="py-2 px-3 font-mono-tabular text-[12px]">
                      {snap.file_count} files · {formatBytes(snap.total_bytes)}
                    </td>
                    <td className="py-2 px-3 text-[12px] text-[var(--cs-text-muted)]">
                      {formatUtc(snap.completed_at ?? snap.started_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selectedSnapshotId && activeSnap && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 space-y-4">
            <Panel
              title="Snapshot Manifest & Verification"
              subtitle={activeSnap.id}
              actions={
                <div className="flex items-center gap-1.5">
                  <select
                    aria-label="Verification depth"
                    value={verifyDepth}
                    onChange={(e) =>
                      setVerifyDepth(e.target.value as "metadata" | "sampled" | "full")
                    }
                    className="text-[12px] border border-[var(--cs-border)] rounded-[4px] px-2 py-1 bg-white"
                  >
                    <option value="metadata">metadata</option>
                    <option value="sampled">sampled</option>
                    <option value="full">full SHA-256</option>
                  </select>
                  <button
                    type="button"
                    disabled={verifyMutation.isPending}
                    onClick={() =>
                      verifyMutation.mutate({ id: activeSnap.id, depth: verifyDepth })
                    }
                    className="text-[12px] font-medium px-2.5 py-1 rounded-[4px] border border-[var(--cs-accent)] text-[var(--cs-accent)] hover:bg-[#eef3f8] disabled:opacity-50"
                  >
                    {verifyMutation.isPending ? "Verifying..." : "Verify"}
                  </button>
                </div>
              }
            >
              <div className="p-4 space-y-3 text-[12px]">
                <div>
                  <div className="text-[var(--cs-text-muted)]">Manifest SHA-256</div>
                  <div className="font-mono-tabular break-all bg-[var(--cs-untrusted-bg)] px-2 py-1 rounded mt-1">
                    {activeSnap.manifest_sha256}
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <span className="text-[var(--cs-text-muted)]">Integrity:</span>{" "}
                    <StatusBadge value={activeSnap.integrity_status} />
                  </div>
                  <div>
                    <span className="text-[var(--cs-text-muted)]">Last Verified:</span>{" "}
                    <span className="font-mono-tabular">
                      {formatUtc(activeSnap.last_verified_at)}
                    </span>
                  </div>
                </div>
                <div className="border-t border-[var(--cs-border)] pt-3">
                  <div className="font-medium text-[12px] mb-2">Verification History</div>
                  {(detailQuery.data?.verifications ?? []).length === 0 ? (
                    <div className="text-[var(--cs-text-muted)]">No verification runs yet.</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {detailQuery.data?.verifications.map((v) => (
                        <li
                          key={v.id}
                          className="flex items-center justify-between border border-[var(--cs-border)] rounded px-2.5 py-1.5"
                        >
                          <div className="flex items-center gap-2">
                            <StatusBadge value={v.result} />
                            <span className="font-mono-tabular">{v.depth}</span>
                          </div>
                          <span className="text-[var(--cs-text-muted)]">
                            {formatUtc(v.finished_at)}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel
              title="Snapshot Manifest Contents"
              subtitle={`${filesQuery.data?.items.length ?? 0} stored file entries`}
            >
              {(filesQuery.data?.items ?? []).length === 0 ? (
                <EmptyNotice message="No files listed in this snapshot manifest." />
              ) : (
                <div className="overflow-x-auto max-h-[380px] overflow-y-auto">
                  <table className="w-full text-left border-collapse text-[12px]">
                    <thead className="sticky top-0 bg-[#f9fafb] border-b border-[var(--cs-border)] text-[11px] text-[var(--cs-text-muted)]">
                      <tr>
                        <th className="py-2 px-3 font-medium">Relative Path</th>
                        <th className="py-2 px-3 font-medium">Size</th>
                        <th className="py-2 px-3 font-medium">Blob SHA-256</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--cs-border)]">
                      {(filesQuery.data?.items ?? []).map((f, idx) => {
                        const relPath = f.rel_path_untrusted ?? f.rel_path ?? "—";
                        const fileHash = f.sha256 ?? f.blob_sha256;
                        return (
                          <tr key={`${relPath}-${idx}`}>
                            <td className="py-1.5 px-3 font-mono-tabular">{relPath}</td>
                            <td className="py-1.5 px-3 font-mono-tabular">
                              {formatBytes(f.size_bytes)}
                            </td>
                            <td className="py-1.5 px-3 font-mono-tabular text-[var(--cs-text-muted)]">
                              {shortHex(fileHash, 16)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}
    </div>
  );
}

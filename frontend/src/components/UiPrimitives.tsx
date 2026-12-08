import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert } from "lucide-react";

export function formatUtc(ts: string | null | undefined): string {
  if (!ts) return "—";
  return ts.replace("T", " ").replace(/\.\d+Z$/, " UTC").replace(/Z$/, " UTC");
}

export function formatApprovalExpiry(expiresAt: string | null | undefined): {
  expired: boolean;
  label: string;
} {
  if (!expiresAt) return { expired: false, label: "No expiry set" };
  const expMs = Date.parse(expiresAt);
  if (Number.isNaN(expMs)) return { expired: false, label: formatUtc(expiresAt) };
  const diffSec = Math.floor((expMs - Date.now()) / 1000);
  if (diffSec <= 0) {
    const agoMin = Math.max(1, Math.floor(Math.abs(diffSec) / 60));
    if (agoMin >= 60) {
      const h = Math.floor(agoMin / 60);
      return { expired: true, label: `Expired ${h}h ${agoMin % 60}m ago` };
    }
    return { expired: true, label: `Expired ${agoMin}m ago` };
  }
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return {
    expired: false,
    label: mins > 0 ? `${mins}m ${secs}s remaining` : `${secs}s remaining`,
  };
}

export function shortHex(value: string | null | undefined, length = 14): string {
  if (typeof value !== "string" || value.length === 0) return "—";
  return value.length > length ? `${value.slice(0, length)}...` : value;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const s = (severity || "info").toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-[#fbeaea] text-[#a61b1b] border-[#f2c4c4]",
    high: "bg-[#fdf0e3] text-[#b54708] border-[#f3d1ad]",
    medium: "bg-[#fbf3dc] text-[#946200] border-[#e7d49c]",
    low: "bg-[#e6f2f6] text-[#1f6f8b] border-[#b8d8e3]",
    info: "bg-[#f0f2f5] text-[#5b6675] border-[#d9dee5]",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide border rounded-[4px] ${
        styles[s] || styles.info
      }`}
    >
      {s}
    </span>
  );
}

export function StatusBadge({
  status,
  value,
}: {
  status?: string | null;
  value?: string | null;
}) {
  const s = (status ?? value ?? "unknown").toLowerCase();
  let cls = "bg-[#f0f2f5] text-[#42526e] border-[#d9dee5]";
  if (
    ["online", "resolved", "verified", "full_ok", "published", "completed", "allowed", "ok", "closed"].includes(
      s,
    )
  ) {
    cls = "bg-[#e8f4ec] text-[#2e7d4f] border-[#b7dfc5]";
  } else if (
    ["awaiting_approval", "pending", "pending_approval", "needs_human", "sampled_ok", "partial", "mixed", "degraded", "edited"].includes(
      s,
    )
  ) {
    cls = "bg-[#fbf3dc] text-[#946200] border-[#e7d49c]";
  } else if (
    ["offline", "failed", "rejected", "denied", "suspect", "invalidated", "expired", "budget_exhausted", "corrupt"].includes(
      s,
    )
  ) {
    cls = "bg-[#fbeaea] text-[#a61b1b] border-[#f2c4c4]";
  } else if (["investigating", "executing", "verifying", "running", "recommending"].includes(s)) {
    cls = "bg-[#e6eff7] text-[#1f4e79] border-[#bdd2e6]";
  }
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium border rounded-[4px] ${cls}`}
    >
      {s.replace(/_/g, " ")}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: string | null | undefined }) {
  const m = (mode || "—").toLowerCase();
  const label =
    m === "agent"
      ? "Agent (Gemini)"
      : m === "mixed"
        ? "Mixed (Agent + Baseline)"
        : m === "baseline"
          ? "Baseline (Deterministic)"
          : m;
  const cls =
    m === "agent"
      ? "bg-[#e6eff7] text-[#1f4e79] border-[#bdd2e6]"
      : m === "mixed"
        ? "bg-[#fbf3dc] text-[#946200] border-[#e7d49c]"
        : "bg-[#f0f2f5] text-[#42526e] border-[#d9dee5]";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium border rounded-[4px] ${cls}`}>
      {label}
    </span>
  );
}

export function UntrustedText({
  text,
  tainted,
  label,
}: {
  text: string | null | undefined;
  tainted?: boolean;
  label?: string;
}) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5 px-1.5 py-0.5 rounded-[3px] bg-[var(--cs-untrusted-bg)] border border-[var(--cs-border)] font-mono-tabular text-[12px] text-[var(--cs-text)] break-all">
      {label ? (
        <span className="text-[var(--cs-text-muted)] uppercase text-[10px] font-semibold">
          {label}:
        </span>
      ) : null}
      {tainted ? (
        <span className="text-[#a61b1b] font-semibold uppercase text-[10px]">tainted</span>
      ) : null}
      <span>{text || "—"}</span>
    </span>
  );
}

export function MetricTile({
  label,
  value,
  sub,
  sublabel,
  icon,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  sub?: string;
  sublabel?: string;
  icon?: ReactNode;
  tone?: "neutral" | "accent" | "danger" | "ok" | "warn";
}) {
  const valCls: Record<string, string> = {
    neutral: "text-[var(--cs-text)]",
    accent: "text-[var(--cs-accent)]",
    danger: "text-[#a61b1b]",
    ok: "text-[#2e7d4f]",
    warn: "text-[#946200]",
  };
  const caption = sub ?? sublabel;
  return (
    <div className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px] p-3.5 shadow-[0_1px_2px_rgba(16,24,40,0.03)]">
      <div className="flex items-center justify-between gap-2 text-[11px] font-medium uppercase tracking-wide text-[var(--cs-text-muted)]">
        <span>{label}</span>
        {icon ? <span className="shrink-0">{icon}</span> : null}
      </div>
      <div className={`mt-1 text-[22px] font-semibold font-mono-tabular ${valCls[tone]}`}>
        {value}
      </div>
      {caption ? (
        <div className="mt-1 text-[11px] text-[var(--cs-text-muted)] truncate">{caption}</div>
      ) : null}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  right,
  actions,
  children,
}: {
  title: string;
  subtitle?: string;
  right?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const headerRight = right ?? actions;
  return (
    <section className="bg-[var(--cs-surface)] border border-[var(--cs-border)] rounded-[4px] shadow-[0_1px_2px_rgba(16,24,40,0.03)]">
      <div className="px-4 py-2.5 border-b border-[var(--cs-border)] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-[13px] font-semibold text-[var(--cs-text)] m-0">{title}</h2>
          {subtitle ? (
            <div className="text-[11px] text-[var(--cs-text-muted)] mt-0.5">{subtitle}</div>
          ) : null}
        </div>
        {headerRight ? <div className="flex items-center gap-2">{headerRight}</div> : null}
      </div>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function EmptyNotice({ message }: { message: string }) {
  return (
    <div className="py-6 px-4 text-center text-[13px] text-[var(--cs-text-muted)] bg-[#fafbfc] border border-dashed border-[var(--cs-border)] rounded-[4px]">
      {message}
    </div>
  );
}

export function ErrorNotice({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2 p-3 bg-[#fbeaea] border border-[#f2c4c4] text-[#a61b1b] rounded-[4px] text-[13px]">
      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
      <span>{message}</span>
    </div>
  );
}

export function ApproveActionButton({
  label,
  pendingLabel = "Submitting...",
  pending = false,
  disabled = false,
  onClick,
  size = "md",
}: {
  label: string;
  pendingLabel?: string;
  pending?: boolean;
  disabled?: boolean;
  onClick: () => void;
  size?: "sm" | "md";
}) {
  return (
    <button
      type="button"
      disabled={disabled || pending}
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-[4px] border border-[#143758] bg-[#1f4e79] hover:bg-[#163a5a] text-white font-medium shadow-sm transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
        size === "sm" ? "px-3 py-1.5 text-[12px]" : "px-4 py-2 text-[13px]"
      }`}
    >
      <CheckCircle2 className="w-4 h-4 shrink-0 text-white" />
      <span>{pending ? pendingLabel : label}</span>
    </button>
  );
}

export function PillarIcon({ state }: { state: "ok" | "active" | "idle" }) {
  if (state === "ok") return <CheckCircle2 className="w-4 h-4 text-[#2e7d4f]" />;
  if (state === "active") return <ShieldAlert className="w-4 h-4 text-[#1f4e79]" />;
  return <Clock className="w-4 h-4 text-[#5b6675]" />;
}

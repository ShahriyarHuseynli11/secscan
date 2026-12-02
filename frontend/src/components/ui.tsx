import type { ReactNode } from "react";
import { SEV, TAG_INFO, tagLabel } from "../lib/format";
import type { ScanStatus, Severity } from "../lib/types";

export function SeverityBadge({ severity, small }: { severity: Severity; small?: boolean }) {
  const s = SEV[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-mono uppercase tracking-wider ${s.bg} ${s.border} ${s.text} ${
        small ? "px-1.5 py-0.5 text-[10px]" : "px-2 py-1 text-[11px]"
      }`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.bar}`} />
      {s.label}
    </span>
  );
}

const STATUS_STYLE: Record<ScanStatus, string> = {
  queued: "border-ink-500 text-mute",
  cloning: "border-sev-low/50 text-sev-low",
  analyzing: "border-sev-medium/50 text-sev-medium",
  completed: "border-acid/50 text-acid",
  failed: "border-sev-critical/50 text-sev-critical",
};

export function StatusPill({ status }: { status: ScanStatus }) {
  const active = status === "queued" || status === "cloning" || status === "analyzing";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] uppercase tracking-wider ${STATUS_STYLE[status]}`}>
      <span className={`h-1.5 w-1.5 rounded-full bg-current ${active ? "animate-blink" : ""}`} />
      {status}
    </span>
  );
}

export function ErrorNote({ children, onRetry }: { children: ReactNode; onRetry?: () => void }) {
  return (
    <div role="alert" className="flex items-start justify-between gap-4 rounded-xl border border-sev-critical/40 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical">
      <span>{children}</span>
      {onRetry && (
        <button className="btn !py-1 !text-xs" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-blink rounded-lg bg-ink-700/70 ${className}`} />;
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="px-6 py-14 text-center">
      <p className="font-medium text-paper">{title}</p>
      {hint && <p className="mt-1 text-sm text-mute">{hint}</p>}
    </div>
  );
}

export function ScoreChip({ score, grade }: { score: number | null; grade: string | null }) {
  return (
    <span className="num font-mono text-sm">
      {score === null ? "-" : `${score}`}
      {grade && <span className="ml-1.5 text-faint">{grade}</span>}
    </span>
  );
}

export function TagChip({ tag }: { tag: string }) {
  return (
    <span
      title={TAG_INFO[tag]?.hint}
      className="inline-flex items-center rounded border border-ink-500 bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-mute"
    >
      {tagLabel(tag)}
    </span>
  );
}

const CONF_STYLE = { HIGH: "text-paper", MEDIUM: "text-mute", LOW: "text-faint" } as const;

export function Confidence({ value }: { value: "HIGH" | "MEDIUM" | "LOW" | null }) {
  if (!value) return <span className="font-mono text-[10px] text-faint">-</span>;
  return (
    <span className={`font-mono text-[10px] uppercase tracking-wider ${CONF_STYLE[value]}`} title="How likely this finding is real and relevant">
      {value.toLowerCase()} conf.
    </span>
  );
}

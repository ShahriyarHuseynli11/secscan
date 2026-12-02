import { useState } from "react";
import type { Summary } from "../lib/types";

interface Props {
  summary: Summary;
  activeCwe: string;
  activeOwasp: string;
  onCwe: (cwe: string) => void;
  onOwasp: (prefix: string) => void;
}

export default function Breakdown({ summary, activeCwe, activeOwasp, onCwe, onOwasp }: Props) {
  const [mode, setMode] = useState<"owasp" | "cwe">("owasp");
  const rows =
    mode === "owasp"
      ? summary.owasp_breakdown.map((o) => ({
          key: o.owasp ? o.owasp.slice(0, 3) : "none",
          label: o.owasp ?? "Not mapped to OWASP Top 10",
          count: o.count,
          active: activeOwasp === (o.owasp ? o.owasp.slice(0, 3) : "none"),
        }))
      : summary.cwe_breakdown.map((c) => ({
          key: c.cwe ?? "none", label: c.cwe ?? "Unclassified", count: c.count, active: activeCwe === (c.cwe ?? "none"),
        }));
  rows.sort((a, b) => b.count - a.count);
  const max = Math.max(1, ...rows.map((r) => r.count));

  return (
    <div className="panel p-5">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="label">Weakness breakdown</h3>
        <div className="flex rounded-md border border-ink-500 p-0.5" role="tablist" aria-label="Breakdown type">
          {(["owasp", "cwe"] as const).map((m) => (
            <button
              key={m} role="tab" aria-selected={mode === m} onClick={() => setMode(m)}
              className={`rounded px-2.5 py-1 font-mono text-[11px] uppercase tracking-wider ${mode === m ? "bg-acid text-ink-950" : "text-mute hover:text-paper"}`}
            >
              {m === "owasp" ? "OWASP" : "CWE"}
            </button>
          ))}
        </div>
      </div>
      {rows.length === 0 ? (
        <p className="py-16 text-center text-sm text-mute">Nothing to chart.</p>
      ) : (
        <ul className="space-y-1.5">
          {rows.map((r) => (
            <li key={r.key}>
              <button
                onClick={() => (mode === "owasp" ? onOwasp(r.key) : onCwe(r.key))}
                aria-pressed={r.active}
                className={`group w-full rounded-md px-2 py-1.5 text-left transition hover:bg-ink-700/60 ${r.active ? "bg-ink-700/70 ring-1 ring-acid/60" : ""}`}
              >
                <div className="flex items-baseline justify-between gap-3 text-sm">
                  <span className="truncate">{r.label}</span>
                  <span className="num font-mono text-xs text-mute">{r.count}</span>
                </div>
                <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-ink-700">
                  <div className="h-full rounded-full bg-acid/80 transition-all group-hover:bg-acid" style={{ width: `${(r.count / max) * 100}%` }} />
                </div>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

import { fmtDuration } from "../lib/format";
import type { AnalyzerStatus } from "../lib/types";

// Pseudo-analyzers that only carry a note (server policy, correlation, finding cap), not a status chip.
const NOTE_ONLY = ["pipeline", "policy", "correlation"];
const DOT = { ok: "bg-acid", skipped: "bg-faint", error: "bg-sev-critical" } as const;

export default function AnalyzerStrip({ analyzers }: { analyzers: AnalyzerStatus[] }) {
  const failed = analyzers.filter((a) => a.status === "error");
  return (
    <section aria-label="Analyzer status" className="space-y-3">
      {failed.length > 0 && (
        <div role="alert" className="rounded-xl border border-sev-medium/40 bg-sev-medium/10 px-4 py-3 text-sm text-sev-medium">
          <strong className="font-semibold">Partial results.</strong> These analyzers did not complete, so their findings
          are missing from this report:
          <ul className="mt-1.5 list-disc pl-5 text-paper/90">
            {failed.map((a) => (
              <li key={a.tool}>
                <span className="font-mono">{a.tool}</span> - {a.message ?? "failed"}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {analyzers
          .filter((a) => !NOTE_ONLY.includes(a.tool))
          .map((a) => (
            <div key={a.tool} title={a.message ?? undefined} className="panel flex items-center gap-2.5 px-3 py-2 text-sm">
              <span className={`h-2 w-2 rounded-full ${DOT[a.status]}`} />
              <span className="font-mono text-xs uppercase tracking-wider">{a.tool}</span>
              <span className="text-mute">
                {a.status === "ok" ? `${a.findings} found` : a.status === "skipped" ? "skipped" : "failed"}
              </span>
              {a.status === "ok" && <span className="num font-mono text-[11px] text-faint">{fmtDuration(a.duration_seconds)}</span>}
            </div>
          ))}
      </div>
      {analyzers.filter((a) => NOTE_ONLY.includes(a.tool) && a.message).map((a) => (
        <p key={a.tool} className="text-sm text-mute">
          <span className="font-mono text-[11px] uppercase tracking-wider text-faint">{a.tool}</span> {a.message}
        </p>
      ))}
    </section>
  );
}

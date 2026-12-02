import { SEV, SEVERITIES, fmtNumber } from "../lib/format";
import type { Scan, Severity } from "../lib/types";

interface Props {
  scan: Scan;
  active: Severity[];
  onSeverity: (s: Severity) => void;
}

export default function SummaryCards({ scan, active, onSeverity }: Props) {
  const counts: Record<Severity, number> = {
    CRITICAL: scan.counts.critical, HIGH: scan.counts.high, MEDIUM: scan.counts.medium, LOW: scan.counts.low,
  };
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
      {SEVERITIES.map((s, i) => {
        const on = active.includes(s);
        return (
          <button
            key={s}
            onClick={() => onSeverity(s)}
            aria-pressed={on}
            style={{ animationDelay: `${i * 60}ms` }}
            className={`panel animate-rise relative overflow-hidden p-4 text-left transition hover:border-mute ${on ? `${SEV[s].border} ${SEV[s].bg}` : ""}`}
          >
            <span className={`absolute inset-y-0 left-0 w-1 ${SEV[s].bar}`} />
            <div className="label">{SEV[s].label}</div>
            <div className={`num mt-1 text-4xl font-bold ${counts[s] ? SEV[s].text : "text-faint"}`}>{fmtNumber(counts[s])}</div>
          </button>
        );
      })}
      <div className="panel animate-rise p-4" style={{ animationDelay: "240ms" }}>
        <div className="label">Files scanned</div>
        <div className="num mt-1 text-4xl font-bold">{fmtNumber(scan.files_scanned)}</div>
      </div>
      <div className="panel animate-rise p-4" style={{ animationDelay: "300ms" }}>
        <div className="label">Lines of code</div>
        <div className="num mt-1 text-4xl font-bold">{fmtNumber(scan.total_lines)}</div>
      </div>
    </div>
  );
}

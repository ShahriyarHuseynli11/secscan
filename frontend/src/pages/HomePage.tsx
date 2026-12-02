import { Link } from "react-router-dom";
import { api } from "../api/client";
import ScanForm from "../components/ScanForm";
import { ScoreChip, StatusPill } from "../components/ui";
import { timeAgo } from "../lib/format";
import { useAsync } from "../lib/hooks";

const STEPS = [
  ["01", "Clone", "Shallow, size- and time-limited, in a throw-away directory."],
  ["02", "Analyze", "Bandit, Semgrep, a secrets detector and OSV dependency checks."],
  ["03", "Normalize", "One schema: severity, CWE, OWASP category, location, fix advice."],
  ["04", "Review", "Dashboard, scan comparison and JSON / CSV / PDF export."],
];

export default function HomePage() {
  const recent = useAsync(() => api.listScans({ limit: 5 }), []);
  return (
    <div className="space-y-14">
      <section className="animate-rise pt-6">
        <p className="label mb-4">Automated static code security analysis</p>
        <h1 className="max-w-4xl text-5xl font-bold leading-[1.04] tracking-tight sm:text-6xl">
          Point it at a repo.<br />
          <span className="text-acid">Get the audit.</span>
        </h1>
        <p className="mt-5 max-w-2xl text-lg text-mute">
          Paste any public GitHub repository. SecScan clones it, runs four analyzers and turns the results into a
          scored, filterable vulnerability dashboard. Nothing from the repository is ever executed.
        </p>
        <div className="mt-9"><ScanForm /></div>
      </section>

      <section aria-label="How it works" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {STEPS.map(([n, title, text], i) => (
          <div key={n} className="panel animate-rise p-5" style={{ animationDelay: `${i * 70}ms` }}>
            <div className="font-mono text-xs text-acid">{n}</div>
            <div className="mt-2 text-lg font-semibold">{title}</div>
            <p className="mt-1 text-sm text-mute">{text}</p>
          </div>
        ))}
      </section>

      <section aria-label="Recent scans">
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="label">Recent scans</h2>
          <Link to="/history" className="text-sm text-acid hover:underline">View all →</Link>
        </div>
        <div className="panel divide-y divide-ink-600/60">
          {recent.loading && <p className="p-5 text-sm text-mute">Loading…</p>}
          {recent.error && <p className="p-5 text-sm text-sev-critical">{recent.error}</p>}
          {recent.data?.items.length === 0 && <p className="p-5 text-sm text-mute">No scans yet - run your first one above.</p>}
          {recent.data?.items.map((s) => (
            <Link key={s.id} to={`/scans/${s.id}`} className="flex items-center justify-between gap-4 px-5 py-3 hover:bg-ink-700/40">
              <div className="min-w-0">
                <div className="truncate font-medium">{s.repository.full_name}</div>
                <div className="text-xs text-faint">{timeAgo(s.created_at)}</div>
              </div>
              <div className="flex items-center gap-5">
                <ScoreChip score={s.score} grade={s.grade} />
                <StatusPill status={s.status} />
              </div>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}

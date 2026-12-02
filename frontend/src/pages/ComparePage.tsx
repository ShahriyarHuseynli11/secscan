import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { EmptyState, ErrorNote, ScoreChip, SeverityBadge, Skeleton } from "../components/ui";
import { SEV, SEVERITIES, fmtDate, truncateStart } from "../lib/format";
import { useAsync } from "../lib/hooks";
import type { Finding, Scan, Severity } from "../lib/types";

type Tab = "new" | "fixed" | "unchanged";
const TABS: { key: Tab; label: string; tone: string }[] = [
  { key: "new", label: "New", tone: "text-sev-critical" },
  { key: "fixed", label: "Fixed", tone: "text-acid" },
  { key: "unchanged", label: "Unchanged", tone: "text-mute" },
];

function ScanCard({ scan, role }: { scan: Scan; role: string }) {
  return (
    <Link to={`/scans/${scan.id}`} className="panel block p-5 transition hover:border-mute">
      <div className="label">{role} · scan #{scan.id}</div>
      <div className="mt-1 text-sm text-mute">{fmtDate(scan.created_at)}{scan.commit_sha ? ` · ${scan.commit_sha.slice(0, 7)}` : ""}</div>
      <div className="mt-3 text-3xl font-bold"><ScoreChip score={scan.score} grade={scan.grade} /></div>
    </Link>
  );
}

export default function ComparePage() {
  const [sp] = useSearchParams();
  const base = Number(sp.get("base"));
  const target = Number(sp.get("target"));
  const valid = Number.isInteger(base) && base > 0 && Number.isInteger(target) && target > 0 && base !== target;
  const [tab, setTab] = useState<Tab>("new");
  const { data, error, loading, reload } = useAsync(
    () => (valid ? api.compare(base, target) : Promise.resolve(null)),
    [base, target, valid],
  );

  if (!valid) {
    return <ErrorNote>Pick two different scans on the <Link to="/history" className="underline">History</Link> page to compare them.</ErrorNote>;
  }
  if (error) return <div className="space-y-4"><ErrorNote onRetry={reload}>{error}</ErrorNote><Link to="/history" className="btn">← History</Link></div>;
  if (loading || !data) return <div className="space-y-4"><Skeleton className="h-32" /><Skeleton className="h-64" /></div>;

  const delta = data.score_delta;
  const rows: Finding[] = data[tab];
  const counts: Record<Tab, number> = { new: data.new_count, fixed: data.fixed_count, unchanged: data.unchanged_count };
  const deltaFor = (s: Severity) => data.counts_delta[s.toLowerCase() as keyof typeof data.counts_delta];
  // Fixed findings only exist in the older scan; everything else is shown from the newer one.
  const scanFor = (t: Tab) => (t === "fixed" ? data.base.id : data.target.id);

  return (
    <div className="space-y-8">
      <header>
        <p className="label mb-2">Scan comparison</p>
        <h1 className="text-3xl font-bold tracking-tight">{data.target.repository.full_name}</h1>
      </header>

      <section className="grid items-center gap-4 md:grid-cols-[1fr_auto_1fr]">
        <ScanCard scan={data.base} role="Base (older)" />
        <div className="text-center">
          <div className={`num text-5xl font-bold ${delta === null || delta === 0 ? "text-mute" : delta > 0 ? "text-acid" : "text-sev-critical"}`}>
            {delta === null ? "-" : `${delta > 0 ? "+" : ""}${delta}`}
          </div>
          <div className="label mt-1">score change</div>
        </div>
        <ScanCard scan={data.target} role="Target (newer)" />
      </section>

      <section className="grid grid-cols-2 gap-3 sm:grid-cols-4" aria-label="Change in findings per severity">
        {SEVERITIES.map((s) => {
          const d = deltaFor(s);
          return (
            <div key={s} className="panel p-4">
              <div className="label">{SEV[s].label}</div>
              <div className={`num mt-1 text-3xl font-bold ${d === 0 ? "text-faint" : d < 0 ? "text-acid" : "text-sev-critical"}`}>
                {d > 0 ? `+${d}` : d}
              </div>
            </div>
          );
        })}
      </section>

      <section>
        <div className="mb-3 flex gap-2" role="tablist">
          {TABS.map((t) => (
            <button
              key={t.key} role="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key)}
              className={`btn ${tab === t.key ? "!border-acid !bg-ink-700" : ""}`}
            >
              <span className={t.tone}>{counts[t.key]}</span> {t.label}
            </button>
          ))}
        </div>
        {data.truncated && <p className="mb-2 text-xs text-faint">Lists are limited to the 500 most severe entries per tab.</p>}
        <div className="panel divide-y divide-ink-600/60">
          {rows.length === 0 && <EmptyState title={`No ${tab} findings`} />}
          {rows.map((f) => (
            <Link key={f.id} to={`/scans/${scanFor(tab)}/findings/${f.id}`} className="flex items-center gap-4 px-4 py-3 hover:bg-ink-700/40">
              <SeverityBadge severity={f.severity} small />
              <div className="min-w-0 flex-1">
                <div className="truncate font-medium">{f.title || f.rule_id}</div>
                <div className="truncate font-mono text-[11px] text-faint">{f.rule_id}</div>
              </div>
              <div className="hidden font-mono text-xs text-mute sm:block" title={f.file}>
                {truncateStart(f.file, 32)}{f.line ? `:${f.line}` : ""}
              </div>
              <span className="chip !px-1.5 !py-0.5 !text-[10px]">{f.tool}</span>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}

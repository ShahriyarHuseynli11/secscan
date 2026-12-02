import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import AnalyzerStrip from "../components/AnalyzerStrip";
import Breakdown from "../components/Breakdown";
import ExportMenu from "../components/ExportMenu";
import FilesBar from "../components/FilesBar";
import FindingsTable from "../components/FindingsTable";
import ScoreGauge from "../components/ScoreGauge";
import SeverityPie from "../components/SeverityPie";
import SummaryCards from "../components/SummaryCards";
import { ErrorNote, Skeleton, StatusPill } from "../components/ui";
import { fmtBytes, fmtDate, fmtDuration } from "../lib/format";
import { errorMessage } from "../lib/hooks";
import { EMPTY_FILTERS } from "../lib/types";
import type { FindingFilters, Scan, Severity, Summary } from "../lib/types";

const STAGES = [
  { key: "queued", label: "Queued" },
  { key: "cloning", label: "Cloning" },
  { key: "analyzing", label: "Analyzing" },
  { key: "completed", label: "Report" },
] as const;

function Progress({ scan }: { scan: Scan }) {
  const at = STAGES.findIndex((s) => s.key === scan.status);
  return (
    <div className="panel relative overflow-hidden p-8" role="status" aria-live="polite">
      <div className="absolute inset-x-0 top-0 h-0.5 overflow-hidden bg-ink-700">
        <div className="h-full w-1/4 animate-sweep bg-acid" />
      </div>
      <p className="label">Scanning {scan.repository.full_name}</p>
      <ol className="mt-6 grid gap-4 sm:grid-cols-4">
        {STAGES.map((s, i) => (
          <li key={s.key} className={`flex items-center gap-3 ${i <= at ? "text-paper" : "text-faint"}`}>
            <span className={`flex h-8 w-8 items-center justify-center rounded-full border font-mono text-xs ${i < at ? "border-acid bg-acid text-ink-950" : i === at ? "animate-blink border-acid text-acid" : "border-ink-500"}`}>
              {i < at ? "✓" : i + 1}
            </span>
            {s.label}
          </li>
        ))}
      </ol>
      <p className="mt-6 text-sm text-mute">
        Large repositories can take a minute or two. You can leave this page - the scan keeps running and is saved to History.
      </p>
    </div>
  );
}

export default function ScanPage() {
  const params = useParams();
  const scanId = Number(params.id);
  const [scan, setScan] = useState<Scan | null>(null);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [allSummary, setAllSummary] = useState<Summary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);
  const [filters, setFilters] = useState<FindingFilters>(EMPTY_FILTERS);
  const tableRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!Number.isInteger(scanId) || scanId <= 0) return setError("Invalid scan id.");
    let alive = true;
    let timer: number | undefined;
    let consecutiveErrors = 0;
    let sawInProgress = false;
    setScan(null); setSummary(null); setAllSummary(null); setError(null); setFilters(EMPTY_FILTERS);

    const tick = async () => {
      try {
        const s = await api.getScan(scanId);
        if (!alive) return;
        consecutiveErrors = 0;
        setScan(s);
        if (s.status === "completed") {
          sawInProgress = false;
          const sum = await api.summary(scanId);
          if (alive) setSummary(sum);
        } else if (s.status !== "failed") {
          sawInProgress = true;
          timer = window.setTimeout(tick, 1500);
        }
      } catch (e) {
        if (!alive) return;
        consecutiveErrors += 1;
        // Tolerate brief transient glitches while a scan is actively polling.
        if (consecutiveErrors < 3 && sawInProgress) {
          timer = window.setTimeout(tick, 2000);
        } else {
          setError(errorMessage(e));
        }
      }
    };
    tick();
    return () => { alive = false; window.clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, retryTick]);

  // Fetch include_suppressed summary when the user views triaged/all findings so dropdowns stay complete.
  useEffect(() => {
    if (!summary || filters.triage === "open" || allSummary) return;
    let alive = true;
    api.summary(scanId, true).then((s) => alive && setAllSummary(s)).catch(() => undefined);
    return () => { alive = false; };
  }, [scanId, summary, filters.triage, allSummary]);

  // Chart / card clicks set a filter and bring the table into view.
  const focusTable = () => tableRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  const apply = (patch: Partial<FindingFilters>) => { setFilters((f) => ({ ...f, ...patch, page: 0 })); focusTable(); };
  const toggleSeverity = (s: Severity) =>
    apply({ severity: filters.severity.length === 1 && filters.severity[0] === s ? [] : [s] });

  if (error) return <ErrorNote onRetry={Number.isInteger(scanId) && scanId > 0 ? () => setRetryTick((t) => t + 1) : undefined}>{error}</ErrorNote>;
  if (!scan) return <div className="space-y-4"><Skeleton className="h-24" /><Skeleton className="h-64" /></div>;

  const repo = scan.repository;
  return (
    <div className="space-y-8">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="truncate text-3xl font-bold tracking-tight">{repo.full_name}</h1>
            <StatusPill status={scan.status} />
          </div>
          <p className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-mute">
            <a href={repo.url} target="_blank" rel="noopener noreferrer" className="hover:text-acid">{repo.url.replace("https://", "")} ↗</a>
            {scan.branch && <span>{scan.branch}{scan.commit_sha ? `@${scan.commit_sha.slice(0, 7)}` : ""}</span>}
            <span>scan #{scan.id}</span>
            <span>{fmtDate(scan.finished_at ?? scan.created_at)}</span>
            {scan.status === "completed" && <span>{fmtDuration(scan.duration_seconds)} · {fmtBytes(scan.size_bytes)}</span>}
          </p>
        </div>
        {scan.status === "completed" && (
          <div className="flex flex-wrap items-center gap-3">
            <Link to={`/history?repo=${encodeURIComponent(repo.full_name)}`} className="btn !py-1.5 text-xs">Compare scans</Link>
            <ExportMenu scanId={scan.id} />
          </div>
        )}
      </header>

      {scan.status === "failed" && (
        <div className="space-y-4">
          <ErrorNote>
            <strong>Scan failed.</strong> {scan.error ?? "Unknown error."}
          </ErrorNote>
          <Link to="/" className="btn btn-primary">Try another repository</Link>
        </div>
      )}

      {(scan.status === "queued" || scan.status === "cloning" || scan.status === "analyzing") && <Progress scan={scan} />}

      {scan.status === "completed" && !summary && <div className="space-y-4"><Skeleton className="h-40" /><Skeleton className="h-72" /></div>}

      {scan.status === "completed" && summary && (
        <>
          <section className="grid gap-4 lg:grid-cols-[300px_1fr]">
            <div className="panel flex flex-col items-center justify-center p-6">
              <div className="label mb-2">Security score</div>
              <ScoreGauge score={scan.score} grade={scan.grade} />
              <p className="mt-2 text-center text-xs text-faint">Weighted by severity, normalised by code size.</p>
              {scan.raw_score !== null && scan.score !== null && scan.raw_score !== scan.score && (
                <p className="mt-1 text-center font-mono text-[11px] text-acid" title="The score before findings were marked false positive or accepted risk">
                  {scan.raw_score} before triage
                </p>
              )}
            </div>
            <SummaryCards scan={scan} active={filters.severity} onSeverity={toggleSeverity} />
          </section>

          <AnalyzerStrip analyzers={scan.analyzers} />

          {scan.suppressed_count > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-acid/30 bg-acid/[0.05] px-4 py-3 text-sm">
              <span>
                <strong className="font-semibold text-acid">{scan.suppressed_count}</strong> finding{scan.suppressed_count === 1 ? " is" : "s are"} triaged
                (false positive or accepted risk). The cards, charts and score show open findings only.
              </span>
              <button className="btn !py-1 text-xs" onClick={() => apply({ triage: "suppressed" })}>Show triaged findings</button>
            </div>
          )}

          <section className="grid gap-4 lg:grid-cols-3">
            <SeverityPie counts={summary.severity_counts} active={filters.severity} onSelect={toggleSeverity} />
            <FilesBar files={summary.top_files} onSelect={(file) => apply({ file })} />
            <Breakdown
              summary={summary} activeCwe={filters.cwe} activeOwasp={filters.owasp}
              onCwe={(cwe) => apply({ cwe: filters.cwe === cwe ? "" : cwe })}
              onOwasp={(owasp) => apply({ owasp: filters.owasp === owasp ? "" : owasp })}
            />
          </section>

          <div ref={tableRef} className="scroll-mt-20">
            <h2 className="label mb-3">Findings</h2>
            <FindingsTable
              scanId={scan.id}
              summary={filters.triage === "open" ? summary : (allSummary ?? summary)}
              filters={filters}
              onChange={setFilters}
            />
          </div>
        </>
      )}
    </div>
  );
}

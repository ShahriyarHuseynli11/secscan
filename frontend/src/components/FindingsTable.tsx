import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { PAGE_SIZE, api } from "../api/client";
import { SEV, SEVERITIES, TAG_INFO, fmtNumber, tagLabel, truncateStart } from "../lib/format";
import { errorMessage } from "../lib/hooks";
import { EMPTY_FILTERS } from "../lib/types";
import type { Finding, FindingFilters, Page, Severity, Summary } from "../lib/types";
import { Confidence, EmptyState, ErrorNote, SeverityBadge, Skeleton, TagChip } from "./ui";
import { TriageBadge } from "./TriagePanel";

interface Props {
  scanId: number;
  summary: Summary;
  filters: FindingFilters;
  onChange: (next: FindingFilters) => void;
}

type SortKey = FindingFilters["sortBy"];
const COLUMNS: { key: SortKey; label: string; className?: string }[] = [
  { key: "severity", label: "Severity" },
  { key: "rule", label: "Finding" },
  { key: "file", label: "Location" },
  { key: "tool", label: "Tool" },
  { key: "cwe", label: "CWE" },
];

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export default function FindingsTable({ scanId, summary, filters, onChange }: Props) {
  const navigate = useNavigate();
  const [page, setPage] = useState<Page<Finding> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Text inputs keep local state and push each field independently after a short pause,
  // so typing in one input can never overwrite an external filter change (e.g. clicking FilesBar).
  const [fileText, setFileText] = useState(filters.file);
  const [searchText, setSearchText] = useState(filters.q);
  const debFile = useDebounced(fileText, 300);
  const debSearch = useDebounced(searchText, 300);
  const latestFilters = useRef(filters);
  latestFilters.current = filters;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  useEffect(() => setFileText(filters.file), [filters.file]);
  useEffect(() => setSearchText(filters.q), [filters.q]);
  useEffect(() => {
    if (debFile === fileText && debFile !== latestFilters.current.file) {
      onChangeRef.current({ ...latestFilters.current, file: debFile, page: 0 });
    }
  }, [debFile, fileText]);
  useEffect(() => {
    if (debSearch === searchText && debSearch !== latestFilters.current.q) {
      onChangeRef.current({ ...latestFilters.current, q: debSearch, page: 0 });
    }
  }, [debSearch, searchText]);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    api.findings(scanId, filters)
      .then((p) => { if (alive) { setPage(p); setError(null); } })
      .catch((e) => alive && setError(errorMessage(e)))
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [scanId, filters]);

  const set = (patch: Partial<FindingFilters>) => onChange({ ...filters, ...patch, page: patch.page ?? 0 });
  const toggleSeverity = (s: Severity) =>
    set({ severity: filters.severity.includes(s) ? filters.severity.filter((x) => x !== s) : [...filters.severity, s] });
  const sortBy = (key: SortKey) =>
    set({ sortBy: key, sortDir: filters.sortBy === key ? (filters.sortDir === "asc" ? "desc" : "asc") : key === "severity" ? "desc" : "asc" });

  const total = page?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const dirty =
    filters.severity.length > 0 || filters.tool.length > 0 || filters.file || filters.cwe || filters.owasp || filters.q ||
    filters.minConfidence || filters.tag || filters.triage !== "open";
  const tools = Object.keys(summary.tool_counts);
  const cwes = summary.cwe_breakdown;
  const owasps = summary.owasp_breakdown;

  return (
    <section className="panel overflow-hidden" aria-label="Findings">
      <div className="space-y-3 border-b border-ink-600 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="label mr-1">Severity</span>
          {SEVERITIES.map((s) => {
            const on = filters.severity.includes(s);
            return (
              <button key={s} onClick={() => toggleSeverity(s)} aria-pressed={on}
                className={`chip ${on ? `${SEV[s].bg} ${SEV[s].border} !text-paper` : ""}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${SEV[s].bar}`} />{SEV[s].label}
              </button>
            );
          })}
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <input className="input" placeholder="Search findings…" aria-label="Search findings" value={searchText} onChange={(e) => setSearchText(e.target.value)} />
          <input className="input font-mono" placeholder="Filter by file path…" aria-label="Filter by file" value={fileText} onChange={(e) => setFileText(e.target.value)} />
          <select className="input" aria-label="Filter by tool" value={filters.tool[0] ?? ""} onChange={(e) => set({ tool: e.target.value ? [e.target.value] : [] })}>
            <option value="">All tools</option>
            {tools.map((t) => <option key={t} value={t}>{t} ({summary.tool_counts[t]})</option>)}
          </select>
          <select className="input" aria-label="Filter by CWE" value={filters.cwe} onChange={(e) => set({ cwe: e.target.value })}>
            <option value="">All CWEs</option>
            {cwes.map((c) => <option key={c.cwe ?? "none"} value={c.cwe ?? "none"}>{c.cwe ?? "Unclassified"} ({c.count})</option>)}
          </select>
          <select className="input" aria-label="Filter by OWASP category" value={filters.owasp} onChange={(e) => set({ owasp: e.target.value })}>
            <option value="">All OWASP categories</option>
            {owasps.map((o) => {
              const key = o.owasp ? o.owasp.slice(0, 3) : "none";
              return <option key={key} value={key}>{o.owasp ?? "Not mapped"} ({o.count})</option>;
            })}
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="label mr-1">Show</span>
          {([["open", "Open"], ["suppressed", "Triaged"], ["all", "All"]] as const).map(([value, label]) => (
            <button key={value} onClick={() => set({ triage: value })} aria-pressed={filters.triage === value}
              className={`chip ${filters.triage === value ? "!border-acid !text-paper" : ""}`}>{label}</button>
          ))}
          <span className="text-xs text-faint">
            {summary.scan.suppressed_count} triaged finding{summary.scan.suppressed_count === 1 ? "" : "s"} (false positive or accepted risk) are left out of the open counts and the score.
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="label mr-1">Trust</span>
          <select className="input !w-auto" aria-label="Minimum confidence" value={filters.minConfidence}
            onChange={(e) => set({ minConfidence: e.target.value as FindingFilters["minConfidence"] })}>
            <option value="">All confidence levels</option>
            <option value="MEDIUM">Medium confidence and above</option>
            <option value="HIGH">High confidence only</option>
          </select>
          <select className="input !w-auto" aria-label="Filter by context" value={filters.tag}
            onChange={(e) => set({ tag: e.target.value })}>
            <option value="">Any context</option>
            {Object.keys(TAG_INFO).map((t) => <option key={t} value={t}>{tagLabel(t)}</option>)}
          </select>
          <span className="text-xs text-faint">Lower-confidence findings are never hidden unless you choose to.</span>
        </div>
        {dirty && (
          <button className="text-sm text-acid hover:underline" onClick={() => onChange({ ...EMPTY_FILTERS, sortBy: filters.sortBy, sortDir: filters.sortDir })}>
            Clear all filters
          </button>
        )}
      </div>

      {error && <div className="p-4"><ErrorNote>{error}</ErrorNote></div>}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <thead>
            <tr className="label">
              {COLUMNS.map((c) => {
                const on = filters.sortBy === c.key;
                return (
                  <th key={c.key} className="px-4 py-3 font-normal" aria-sort={on ? (filters.sortDir === "asc" ? "ascending" : "descending") : "none"}>
                    <button onClick={() => sortBy(c.key)} className={`inline-flex items-center gap-1 uppercase tracking-[0.14em] hover:text-paper ${on ? "text-acid" : ""}`}>
                      {c.label}<span aria-hidden="true">{on ? (filters.sortDir === "asc" ? "↑" : "↓") : ""}</span>
                    </button>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className={loading && page ? "opacity-50 transition-opacity" : ""}>
            {loading && !page &&
              Array.from({ length: 6 }).map((_, i) => (
                <tr key={i}><td colSpan={5} className="px-4 py-2"><Skeleton className="h-9" /></td></tr>
              ))}
            {page?.items.map((f) => (
              <tr
                key={f.id} onClick={() => navigate(`/scans/${scanId}/findings/${f.id}`)}
                className="cursor-pointer border-t border-ink-600/60 transition-colors hover:bg-ink-700/40"
              >
                <td className="px-4 py-3 align-top"><SeverityBadge severity={f.severity} small /></td>
                <td className="px-4 py-3 align-top">
                  <Link to={`/scans/${scanId}/findings/${f.id}`} onClick={(e) => e.stopPropagation()} className="font-medium hover:text-acid">
                    {f.title || f.rule_id}
                  </Link>
                  <div className="mt-0.5 max-w-[36ch] truncate font-mono text-[11px] text-faint" title={f.rule_id}>{f.rule_id}</div>
                  {(f.triage || f.tags.length > 0) && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {f.triage && <TriageBadge triage={f.triage} />}
                      {f.tags.map((t) => <TagChip key={t} tag={t} />)}
                    </div>
                  )}
                </td>
                <td className="px-4 py-3 align-top font-mono text-xs">
                  <span title={f.file}>{truncateStart(f.file, 34)}</span>
                  {f.line ? <span className="text-faint">:{f.line}</span> : null}
                </td>
                <td className="px-4 py-3 align-top">
                  <span className="chip !px-1.5 !py-0.5 !text-[10px]">{f.tool}</span>
                  <div className="mt-1"><Confidence value={f.confidence} /></div>
                </td>
                <td className="px-4 py-3 align-top font-mono text-xs text-mute">{f.cwe ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {page && page.items.length === 0 && (
          <EmptyState title={dirty ? "No findings match these filters" : "No findings"} hint={dirty ? "Try removing a filter." : "This scan came back clean."} />
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-ink-600 px-4 py-3 text-sm text-mute">
        <span className="num">
          {total === 0 ? "0 findings" : `${fmtNumber(filters.page * PAGE_SIZE + 1)}–${fmtNumber(Math.min(total, (filters.page + 1) * PAGE_SIZE))} of ${fmtNumber(total)}`}
        </span>
        <div className="flex items-center gap-2">
          <button className="btn !px-3 !py-1.5" disabled={filters.page === 0} onClick={() => onChange({ ...filters, page: filters.page - 1 })}>← Prev</button>
          <span className="num font-mono text-xs">{filters.page + 1} / {pages}</span>
          <button className="btn !px-3 !py-1.5" disabled={filters.page + 1 >= pages} onClick={() => onChange({ ...filters, page: filters.page + 1 })}>Next →</button>
        </div>
      </div>
    </section>
  );
}

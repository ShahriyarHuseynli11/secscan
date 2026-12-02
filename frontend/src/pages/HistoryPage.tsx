import { useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { EmptyState, ErrorNote, ScoreChip, Skeleton, StatusPill } from "../components/ui";
import { fmtDate, fmtNumber } from "../lib/format";
import { useAsync } from "../lib/hooks";

const HISTORY_PAGE_SIZE = 50;

export default function HistoryPage() {
  const [sp, setSp] = useSearchParams();
  const repo = sp.get("repo") ?? "";
  const navigate = useNavigate();
  const [selected, setSelected] = useState<number[]>([]);
  const [page, setPage] = useState(0);

  const repos = useAsync(() => api.repositories(), []);
  const scans = useAsync(
    () => api.listScans({ repo: repo || undefined, limit: HISTORY_PAGE_SIZE, offset: page * HISTORY_PAGE_SIZE }),
    [repo, page],
  );

  const byId = useMemo(() => new Map((scans.data?.items ?? []).map((s) => [s.id, s])), [scans.data]);
  const selectedRepo = selected.length ? byId.get(selected[0])?.repository.id : undefined;

  const toggle = (id: number) =>
    setSelected((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : cur.length < 2 ? [...cur, id] : [cur[1], id]));

  const compare = () => {
    const [a, b] = [...selected].sort((x, y) => x - y); // older scan = base
    navigate(`/compare?base=${a}&target=${b}`);
  };

  const total = scans.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / HISTORY_PAGE_SIZE));

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="label mb-2">Scan history</p>
          <h1 className="text-3xl font-bold tracking-tight">{repo || "All repositories"}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <select
            className="input !w-auto min-w-[220px]" aria-label="Filter by repository" value={repo}
            onChange={(e) => { setSelected([]); setPage(0); setSp(e.target.value ? { repo: e.target.value } : {}); }}
          >
            <option value="">All repositories</option>
            {repos.data?.map((r) => <option key={r.id} value={r.full_name}>{r.full_name} ({r.scan_count})</option>)}
          </select>
          <button className="btn btn-primary" disabled={selected.length !== 2} onClick={compare}>
            Compare selected ({selected.length}/2)
          </button>
        </div>
      </header>

      <p className="text-sm text-mute">Tick two completed scans of the same repository to see what was introduced, fixed or left unchanged.</p>

      {scans.error && <ErrorNote onRetry={scans.reload}>{scans.error}</ErrorNote>}
      {scans.loading && !scans.data && <Skeleton className="h-48" />}

      {scans.data && (
        <div className={`panel overflow-x-auto ${scans.loading ? "opacity-60 transition-opacity" : ""}`}>
          {scans.data.items.length === 0 ? (
            <EmptyState title="No scans yet" hint="Run a scan from the home page." />
          ) : (
            <>
              <table className="w-full min-w-[820px] text-left text-sm">
                <thead>
                  <tr className="label">
                    <th className="w-10 px-4 py-3" />
                    <th className="px-4 py-3 font-normal">Repository</th>
                    <th className="px-4 py-3 font-normal">When</th>
                    <th className="px-4 py-3 font-normal">Status</th>
                    <th className="px-4 py-3 font-normal">Score</th>
                    <th className="px-4 py-3 font-normal">C / H / M / L</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.data.items.map((s) => {
                    const eligible = s.status === "completed" && (selectedRepo === undefined || selectedRepo === s.repository.id);
                    return (
                      <tr key={s.id} className="border-t border-ink-600/60 hover:bg-ink-700/40">
                        <td className="px-4 py-3">
                          <input
                            type="checkbox" className="h-4 w-4 accent-[#c8ff4d]" aria-label={`Select scan ${s.id} for comparison`}
                            checked={selected.includes(s.id)} disabled={!eligible && !selected.includes(s.id)} onChange={() => toggle(s.id)}
                          />
                        </td>
                        <td className="px-4 py-3">
                          <Link to={`/scans/${s.id}`} className="font-medium hover:text-acid">{s.repository.full_name}</Link>
                          <div className="font-mono text-[11px] text-faint">#{s.id}{s.commit_sha ? ` · ${s.commit_sha.slice(0, 7)}` : ""}</div>
                        </td>
                        <td className="px-4 py-3 text-mute">{fmtDate(s.created_at)}</td>
                        <td className="px-4 py-3"><StatusPill status={s.status} /></td>
                        <td className="px-4 py-3"><ScoreChip score={s.score} grade={s.grade} /></td>
                        <td className="num px-4 py-3 font-mono text-xs">
                          {s.status === "completed" ? (
                            <>
                              <span className="text-sev-critical">{s.counts.critical}</span> / <span className="text-sev-high">{s.counts.high}</span> /{" "}
                              <span className="text-sev-medium">{s.counts.medium}</span> / <span className="text-sev-low">{s.counts.low}</span>
                            </>
                          ) : "-"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {total > HISTORY_PAGE_SIZE && (
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-ink-600 px-4 py-3 text-sm text-mute">
                  <span className="num">
                    {fmtNumber(page * HISTORY_PAGE_SIZE + 1)}–{fmtNumber(Math.min(total, (page + 1) * HISTORY_PAGE_SIZE))} of {fmtNumber(total)}
                  </span>
                  <div className="flex items-center gap-2">
                    <button className="btn !px-3 !py-1.5" disabled={page === 0} onClick={() => { setSelected([]); setPage((p) => p - 1); }}>← Prev</button>
                    <span className="num font-mono text-xs">{page + 1} / {pages}</span>
                    <button className="btn !px-3 !py-1.5" disabled={page + 1 >= pages} onClick={() => { setSelected([]); setPage((p) => p + 1); }}>Next →</button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

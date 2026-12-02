import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import { STATUS_LABEL } from "../components/TriagePanel";
import { EmptyState, ErrorNote, SeverityBadge, Skeleton } from "../components/ui";
import { fmtDate, truncateStart } from "../lib/format";
import { useAsync } from "../lib/hooks";
import type { TriageDecision } from "../lib/types";

export default function TriagePage() {
  const [sp, setSp] = useSearchParams();
  const repo = sp.get("repo") ?? "";
  const [inactive, setInactive] = useState(false);
  const repos = useAsync(() => api.repositories(), []);

  // Default to the first known repository so the page is useful straight away.
  useEffect(() => {
    if (!repo && repos.data?.length) setSp({ repo: repos.data[0].full_name }, { replace: true });
  }, [repo, repos.data, setSp]);

  const decisions = useAsync<TriageDecision[]>(
    () => (repo ? api.triageDecisions(repo, inactive) : Promise.resolve([])), [repo, inactive]);
  const latest = repos.data?.find((r) => r.full_name.toLowerCase() === repo.toLowerCase())?.latest_scan_id;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="label mb-2">Triage decisions</p>
          <h1 className="text-3xl font-bold tracking-tight">{repo || "No repository yet"}</h1>
          <p className="mt-2 max-w-2xl text-sm text-mute">
            Findings someone marked as a false positive or an accepted risk. They are excluded from the open counts and
            the score. Open a finding in a scan to change a decision.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <select className="input !w-auto min-w-[220px]" aria-label="Repository" value={repo} onChange={(e) => setSp({ repo: e.target.value })}>
            {repos.data?.map((r) => <option key={r.id} value={r.full_name}>{r.full_name}</option>)}
          </select>
          <label className="flex items-center gap-2 text-sm text-mute">
            <input type="checkbox" className="h-4 w-4 accent-[#c8ff4d]" checked={inactive} onChange={(e) => setInactive(e.target.checked)} />
            Include revoked and expired
          </label>
          {latest && <Link to={`/scans/${latest}`} className="btn !py-1.5 text-xs">Latest scan →</Link>}
        </div>
      </header>

      {repos.error && <ErrorNote onRetry={repos.reload}>{repos.error}</ErrorNote>}
      {decisions.error && <ErrorNote onRetry={decisions.reload}>{decisions.error}</ErrorNote>}
      {decisions.loading && !decisions.data && <Skeleton className="h-40" />}
      {decisions.data && (
        <div className={`panel overflow-x-auto ${decisions.loading ? "opacity-60 transition-opacity" : ""}`}>
          {decisions.data.length === 0 ? (
            <EmptyState title="No triage decisions" hint="Findings you mark as false positive or accepted risk appear here." />
          ) : (
            <table className="w-full min-w-[900px] text-left text-sm">
              <thead>
                <tr className="label">
                  {["Finding", "Decision", "Reason", "By", "When", "State"].map((h) => <th key={h} className="px-4 py-3 font-normal">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {decisions.data.map((d) => (
                  <tr key={d.group_key} className={`border-t border-ink-600/60 align-top ${d.active ? "" : "opacity-60"}`}>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2"><SeverityBadge severity={d.severity} small /><span className="font-medium">{d.title}</span></div>
                      <div className="mt-0.5 font-mono text-[11px] text-faint">
                        <span title={d.rule_id}>{d.rule_id.length > 40 ? `${d.rule_id.slice(0, 40)}…` : d.rule_id}</span>
                        {" · "}
                        <span title={d.file}>{truncateStart(d.file, 36)}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">{STATUS_LABEL[d.status]}</td>
                    <td className="max-w-[360px] whitespace-pre-wrap break-words px-4 py-3 text-mute">{d.reason}</td>
                    <td className="px-4 py-3 font-mono text-xs">{d.created_by}</td>
                    <td className="px-4 py-3 text-xs text-mute">{fmtDate(d.created_at)}{d.expires_at ? <div className="text-faint">until {fmtDate(d.expires_at)}</div> : null}</td>
                    <td className="px-4 py-3 text-xs">
                      {d.active ? <span className="text-acid">active</span> : d.revoked_at ? <span className="text-faint">revoked by {d.revoked_by}</span> : <span className="text-faint">expired</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}

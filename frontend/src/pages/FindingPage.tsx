import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import CodeSnippet from "../components/CodeSnippet";
import TriagePanel, { TriageBadge } from "../components/TriagePanel";
import { Confidence, ErrorNote, SeverityBadge, Skeleton, TagChip } from "../components/ui";
import { TAG_INFO, cweNumber, githubBlobUrl, safeHttpUrl } from "../lib/format";
import { useAsync } from "../lib/hooks";

function Meta({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="label">{label}</dt>
      <dd className="mt-1 break-words font-mono text-sm">{children}</dd>
    </div>
  );
}

export default function FindingPage() {
  const params = useParams();
  const scanId = Number(params.id);
  const findingId = Number(params.fid);
  const validIds = Number.isInteger(scanId) && scanId > 0 && Number.isInteger(findingId) && findingId > 0;
  const { data, error, loading, reload } = useAsync(
    async () => {
      if (!validIds) return null;
      const [finding, scan] = await Promise.all([api.finding(scanId, findingId), api.getScan(scanId)]);
      return { finding, scan };
    },
    [scanId, findingId, validIds],
  );

  if (!validIds) {
    return <div className="space-y-4"><ErrorNote>Invalid scan or finding id.</ErrorNote><Link to="/history" className="btn">← History</Link></div>;
  }
  if (error) return <div className="space-y-4"><ErrorNote onRetry={reload}>{error}</ErrorNote><Link to={`/scans/${scanId}`} className="btn">← Back to scan</Link></div>;
  if (loading || !data) return <div className="space-y-4"><Skeleton className="h-16" /><Skeleton className="h-64" /></div>;

  const { finding: f, scan } = data;
  const cwe = cweNumber(f.cwe);
  const ghUrl = githubBlobUrl(scan.repository.url, scan.commit_sha, f.file, f.line);
  const refs = f.references.map(safeHttpUrl).filter((u): u is string => u !== null);
  const corroboratedToolCount = new Set([f.tool, ...f.corroboration.map((c) => c.tool)]).size;
  const hasLower = f.tags.some((t) => TAG_INFO[t]?.effect === "lower");
  const hasRaise = f.tags.some((t) => TAG_INFO[t]?.effect === "raise");
  const ctxTitle = hasRaise && !hasLower ? "Why confidence is higher" : hasLower && !hasRaise ? "Why this may matter less" : "Confidence & context";
  const ctxVerb = hasRaise && !hasLower ? "raised because" : hasLower && !hasRaise ? "lowered because" : "informed by";

  return (
    <article className="mx-auto max-w-4xl space-y-8">
      <nav className="flex items-center gap-2 font-mono text-xs text-mute" aria-label="Breadcrumb">
        <Link to={`/scans/${scanId}`} className="hover:text-acid">← {scan.repository.full_name}</Link>
        <span className="text-faint">/ scan #{scanId} / finding #{f.id}</span>
      </nav>

      <header className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={f.severity} />
          {f.triage && <TriageBadge triage={f.triage} />}
          {f.corroboration.length > 0 && (
            <span className="rounded-md border border-acid/40 px-2 py-1 font-mono text-[11px] uppercase tracking-wider text-acid"
              title="Different analyzers reported the same issue at the same place">
              confirmed by {corroboratedToolCount} tools
            </span>
          )}
        </div>
        <h1 className="text-3xl font-bold leading-tight tracking-tight">{f.title || f.rule_id}</h1>
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-sm text-mute">
          <span className="break-all">{f.file}{f.line ? `:${f.line}` : ""}</span>
          {ghUrl && <a href={ghUrl} target="_blank" rel="noopener noreferrer" className="text-acid hover:underline">view on GitHub ↗</a>}
        </p>
      </header>

      <section aria-labelledby="code-h">
        <h2 id="code-h" className="label mb-2">Vulnerable code</h2>
        <CodeSnippet code={f.code_snippet} startLine={f.snippet_start_line} flaggedFrom={f.line} flaggedTo={f.end_line ?? f.line} severity={f.severity} />
      </section>

      {f.trace.length > 0 && (
        <section aria-labelledby="flow-h" className="panel p-6">
          <h2 id="flow-h" className="label mb-1">Data flow</h2>
          <p className="mb-4 text-sm text-mute">How attacker-controlled input reaches the dangerous call, step by step (Semgrep taint analysis).</p>
          <ol className="space-y-2">
            {f.trace.map((step, i) => (
              <li key={i} className="flex items-start gap-3">
                <span className={`mt-0.5 w-24 shrink-0 rounded border px-1.5 py-0.5 text-center font-mono text-[10px] uppercase tracking-wider ${
                  step.kind === "source" ? "border-sev-medium/50 text-sev-medium" : step.kind === "sink" ? "border-sev-critical/50 text-sev-critical" : "border-ink-500 text-mute"}`}>
                  {step.kind === "propagation" ? "flows via" : step.kind}
                </span>
                <div className="min-w-0">
                  <code className="break-all font-mono text-[13px]">{step.code}</code>
                  <div className="font-mono text-[11px] text-faint">{step.file}{step.line ? `:${step.line}` : ""}</div>
                </div>
              </li>
            ))}
          </ol>
        </section>
      )}

      {f.corroboration.length > 0 && (
        <section aria-labelledby="corr-h" className="panel p-6">
          <h2 id="corr-h" className="label mb-2">Also reported by</h2>
          <ul className="space-y-1 text-sm">
            {f.corroboration.map((c) => (
              <li key={`${c.tool}:${c.rule_id}`} className="flex items-center gap-2">
                <span className="chip !px-1.5 !py-0.5 !text-[10px]">{c.tool}</span>
                <span className="break-all font-mono text-xs text-mute">{c.rule_id}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section aria-labelledby="desc-h" className="panel p-6">
        <h2 id="desc-h" className="label mb-2">What's wrong</h2>
        <p className="whitespace-pre-line leading-relaxed text-paper/90">{f.description || "No description provided by the analyzer."}</p>
      </section>

      {f.tags.length > 0 && (
        <section aria-labelledby="ctx-h" className="rounded-xl border border-ink-500 bg-ink-800/60 p-6">
          <h2 id="ctx-h" className="label mb-3">{ctxTitle}</h2>
          <p className="mb-3 text-sm text-mute">
            Severity shows the impact <em>if</em> this is real. Confidence is <Confidence value={f.confidence} />, {ctxVerb}:
          </p>
          <ul className="space-y-2">
            {f.tags.map((t) => (
              <li key={t} className="flex items-start gap-3 text-sm">
                <TagChip tag={t} />
                <span className="text-paper/85">{TAG_INFO[t]?.hint ?? "Context signal."}</span>
              </li>
            ))}
          </ul>
          {hasLower && (
            <p className="mt-3 text-xs text-faint">The finding is still reported and still counts toward the score, at reduced weight when confidence is low.</p>
          )}
        </section>
      )}

      <section aria-labelledby="fix-h" className="rounded-xl border border-acid/40 bg-acid/[0.06] p-6">
        <h2 id="fix-h" className="label !text-acid mb-2">How to fix it</h2>
        <p className="whitespace-pre-line leading-relaxed">{f.remediation}</p>
      </section>

      <TriagePanel scanId={scanId} finding={f} onChanged={reload} />

      <section aria-labelledby="meta-h" className="panel p-6">
        <h2 id="meta-h" className="label mb-4">Details</h2>
        <dl className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          <Meta label="Tool">{f.tool}</Meta>
          <Meta label="Rule">{f.rule_id}</Meta>
          <Meta label="Confidence">{f.confidence ?? "-"}</Meta>
          <Meta label="Context tags">{f.tags.length ? f.tags.join(", ") : "-"}</Meta>
          <Meta label="CWE">
            {cwe ? <a href={`https://cwe.mitre.org/data/definitions/${cwe}.html`} target="_blank" rel="noopener noreferrer" className="text-acid hover:underline">{f.cwe} ↗</a> : "-"}
          </Meta>
          <Meta label="OWASP Top 10">
            {f.owasp ? <a href="https://owasp.org/Top10/" target="_blank" rel="noopener noreferrer" className="text-acid hover:underline">{f.owasp} ↗</a> : "-"}
          </Meta>
          <Meta label="Fingerprint">{f.fingerprint.slice(0, 12)}</Meta>
        </dl>
        {refs.length > 0 && (
          <div className="mt-6">
            <div className="label mb-2">References</div>
            <ul className="space-y-1 text-sm">
              {refs.map((u) => (
                <li key={u}><a href={u} target="_blank" rel="noopener noreferrer" className="break-all text-acid hover:underline">{u}</a></li>
              ))}
            </ul>
          </div>
        )}
      </section>
    </article>
  );
}

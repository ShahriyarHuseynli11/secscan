import { FormEvent, useState } from "react";
import { api } from "../api/client";
import { useAuth } from "../lib/auth";
import { fmtDate, timeAgo } from "../lib/format";
import { errorMessage } from "../lib/hooks";
import type { Finding, TriageInfo, TriageStatus } from "../lib/types";

export const STATUS_LABEL: Record<TriageStatus, string> = { false_positive: "False positive", accepted_risk: "Accepted risk" };
const MIN_REASON = 10;

function expiryText(iso: string | null): string {
  if (!iso) return "never expires";
  const days = Math.ceil((new Date(iso).getTime() - Date.now()) / 86_400_000);
  return days > 0 ? `expires in ${days} day${days === 1 ? "" : "s"} (${fmtDate(iso)})` : "expired";
}

export function TriageBadge({ triage }: { triage: TriageInfo }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-acid/40 bg-acid/10 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-acid"
      title={`${STATUS_LABEL[triage.status]} - decided by ${triage.created_by}: ${triage.reason}`}>
      {STATUS_LABEL[triage.status]}
    </span>
  );
}

interface Props {
  scanId: number;
  finding: Finding;
  onChanged: () => void;
}

/** Record or revoke a triage decision. Decisions are stored on the server (per repository) and
 *  follow this finding across every scan of the repository. */
export default function TriagePanel({ scanId, finding, onChanged }: Props) {
  const { authMode, can, user } = useAuth();
  const [status, setStatus] = useState<TriageStatus>("false_positive");
  const [reason, setReason] = useState("");
  const [days, setDays] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const current = finding.triage;
  const trimmed = reason.trim();

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (trimmed.length < MIN_REASON) return setError(`Give a reason of at least ${MIN_REASON} characters.`);
    setBusy(true);
    setError(null);
    try {
      await api.triage(scanId, finding.id, {
        status, reason: trimmed, expires_in_days: days ? Number(days) : undefined,
      });
      setReason("");
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function revoke() {
    setBusy(true);
    setError(null);
    try {
      await api.revokeTriage(scanId, finding.id);
      onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="triage-h" className="panel space-y-5 p-6">
      <div>
        <h2 id="triage-h" className="label">Triage</h2>
        <p className="mt-1 text-sm text-mute">
          Decisions are stored on the server for this repository and apply to this finding in every scan, past and future.
          They are excluded from the open counts and the score, and never deleted (there is an audit trail).
        </p>
      </div>

      {current && (
        <div className="rounded-lg border border-acid/30 bg-acid/[0.05] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <TriageBadge triage={current} />
            {can("analyst") && (
              <button className="btn !py-1 text-xs" onClick={() => void revoke()} disabled={busy}>Reopen finding</button>
            )}
          </div>
          {/* The reason is user-supplied text: always rendered as a text node, never as HTML. */}
          <p className="mt-3 whitespace-pre-wrap break-words text-sm">{current.reason}</p>
          <p className="mt-2 font-mono text-[11px] text-faint">
            by {current.created_by} · {timeAgo(current.created_at)} · {expiryText(current.expires_at)}
          </p>
        </div>
      )}

      {authMode === "off" && (
        <p className="rounded-lg border border-ink-500 bg-ink-800/60 px-4 py-3 text-sm text-mute">
          Triage is unavailable: this server runs without sign-in, so decisions could not be attributed to anyone.
          Ask the operator to set <code className="font-mono text-paper">SECSCAN_AUTH_MODE=on</code>.
        </p>
      )}
      {authMode === "on" && !can("analyst") && (
        <p className="rounded-lg border border-ink-500 bg-ink-800/60 px-4 py-3 text-sm text-mute">
          You are signed in as <span className="font-mono text-paper">{user?.username}</span> ({user?.role}). The analyst role is needed to change decisions.
        </p>
      )}

      {can("analyst") && (
        <form onSubmit={submit} className="space-y-4" noValidate>
          <fieldset>
            <legend className="label mb-2">{current ? "Change the decision" : "Mark this finding as"}</legend>
            <div className="flex flex-wrap gap-3">
              {(Object.keys(STATUS_LABEL) as TriageStatus[]).map((s) => (
                <label key={s} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-2 text-sm transition ${status === s ? "border-acid bg-acid/10" : "border-ink-500 hover:border-mute"}`}>
                  <input type="radio" name="triage-status" value={s} checked={status === s} onChange={() => { setStatus(s); setDays(""); }} className="accent-[#c8ff4d]" />
                  {STATUS_LABEL[s]}
                </label>
              ))}
            </div>
          </fieldset>
          <div>
            <label htmlFor="triage-reason" className="label mb-1.5 block">Reason (shown to everyone)</label>
            <textarea id="triage-reason" className="input min-h-[90px]" maxLength={1000} value={reason}
              onChange={(e) => setReason(e.target.value)} placeholder="e.g. Only reachable from the test harness; input is a constant." />
            <div className="mt-1 text-right font-mono text-[11px] text-faint">{trimmed.length}/1000 · min {MIN_REASON}</div>
          </div>
          <div>
            <label htmlFor="triage-days" className="label mb-1.5 block">Review again after</label>
            <select id="triage-days" className="input !w-auto" value={days} onChange={(e) => setDays(e.target.value)}>
              <option value="">{status === "accepted_risk" ? "Server default" : "Never expires"}</option>
              {[30, 90, 180, 365].map((d) => <option key={d} value={String(d)}>{d} days</option>)}
            </select>
            <p className="mt-1 text-xs text-faint">
              {status === "accepted_risk"
                ? "The finding reopens automatically when this runs out (defaults to the server's accepted-risk expiry)."
                : "False positives do not expire unless you set a review period."}
            </p>
          </div>
          {error && <p role="alert" className="text-sm text-sev-critical">{error}</p>}
          <button className="btn btn-primary" disabled={busy}>{busy ? "Saving…" : current ? "Replace decision" : "Save decision"}</button>
        </form>
      )}
    </section>
  );
}

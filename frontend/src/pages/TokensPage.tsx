import { FormEvent, useState } from "react";
import { api } from "../api/client";
import { EmptyState, ErrorNote, Skeleton } from "../components/ui";
import { useAuth } from "../lib/auth";
import { fmtDate } from "../lib/format";
import { errorMessage, useAsync } from "../lib/hooks";

export default function TokensPage() {
  const { authMode, user } = useAuth();
  const [name, setName] = useState("");
  const [days, setDays] = useState<string>("90");
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const tokens = useAsync(
    () => (authMode === "on" && user ? api.listTokens() : Promise.resolve([])),
    [authMode, user?.username],
  );

  if (authMode === "off") {
    return (
      <div className="mx-auto max-w-2xl space-y-4">
        <p className="label">API tokens</p>
        <h1 className="text-3xl font-bold tracking-tight">Authentication is disabled</h1>
        <p className="panel p-6 text-sm text-mute">
          This server runs with <code className="font-mono text-paper">SECSCAN_AUTH_MODE=off</code>, so API tokens are not used.
        </p>
      </div>
    );
  }

  async function create(e: FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return setFormError("Give the token a descriptive name (e.g. ci-pipeline).");
    setBusy(true);
    setFormError(null);
    setCreatedToken(null);
    setCopied(false);
    try {
      const created = await api.createToken(trimmed, days ? Number(days) : undefined);
      setCreatedToken(created.token);
      setName("");
      tokens.reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: number) {
    setBusy(true);
    setFormError(null);
    try {
      await api.revokeToken(id);
      tokens.reload();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function copyToken() {
    if (!createdToken) return;
    await navigator.clipboard.writeText(createdToken).catch(() => undefined);
    setCopied(true);
  }

  return (
    <div className="mx-auto max-w-4xl space-y-8">
      <header>
        <p className="label mb-2">API tokens</p>
        <h1 className="text-3xl font-bold tracking-tight">Tokens for {user?.username}</h1>
        <p className="mt-2 max-w-2xl text-sm text-mute">
          Use a bearer token for CI or <code className="font-mono text-paper">scripts/scan_repo.py</code>
          {" "}(<code className="font-mono text-paper">Authorization: Bearer sst_...</code>). Tokens inherit your{" "}
          <span className="font-mono text-paper">{user?.role}</span> role and cannot manage other tokens.
        </p>
      </header>

      <form onSubmit={create} className="panel space-y-4 p-6" noValidate>
        <h2 className="label">Create a token</h2>
        <div className="grid gap-3 sm:grid-cols-[1fr_auto_auto]">
          <input
            className="input" placeholder="Token name (e.g. github-actions)" aria-label="Token name"
            maxLength={80} value={name} onChange={(e) => setName(e.target.value)}
          />
          <select className="input !w-auto" aria-label="Token expiration" value={days} onChange={(e) => setDays(e.target.value)}>
            <option value="30">Expires in 30 days</option>
            <option value="90">Expires in 90 days</option>
            <option value="180">Expires in 180 days</option>
            <option value="365">Expires in 365 days</option>
            <option value="">Never expires</option>
          </select>
          <button className="btn btn-primary" disabled={busy}>{busy ? "Creating…" : "Create token"}</button>
        </div>
        {formError && <p role="alert" className="text-sm text-sev-critical">{formError}</p>}
        {createdToken && (
          <div className="rounded-lg border border-acid/40 bg-acid/[0.06] p-4 space-y-2">
            <p className="text-sm font-medium text-acid">Copy this token now — it will not be shown again.</p>
            <div className="flex flex-wrap items-center gap-2">
              <code className="break-all rounded bg-ink-900 px-3 py-1.5 font-mono text-xs text-paper">{createdToken}</code>
              <button type="button" className="btn !py-1 text-xs" onClick={() => void copyToken()}>
                {copied ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        )}
      </form>

      {tokens.error && <ErrorNote onRetry={tokens.reload}>{tokens.error}</ErrorNote>}
      {tokens.loading && !tokens.data && <Skeleton className="h-40" />}
      {tokens.data && (
        <div className={`panel overflow-x-auto ${tokens.loading ? "opacity-60 transition-opacity" : ""}`}>
          {tokens.data.length === 0 ? (
            <EmptyState title="No active API tokens" hint="Create a token above to authenticate scripts or CI." />
          ) : (
            <table className="w-full min-w-[680px] text-left text-sm">
              <thead>
                <tr className="label">
                  {["Name", "Created", "Last used", "Expires", ""].map((h) => (
                    <th key={h} className="px-4 py-3 font-normal">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {tokens.data.map((t) => (
                  <tr key={t.id} className="border-t border-ink-600/60">
                    <td className="px-4 py-3 font-medium">{t.name}</td>
                    <td className="px-4 py-3 text-xs text-mute">{fmtDate(t.created_at)}</td>
                    <td className="px-4 py-3 text-xs text-mute">{t.last_used_at ? fmtDate(t.last_used_at) : "Never"}</td>
                    <td className="px-4 py-3 text-xs text-mute">{t.expires_at ? fmtDate(t.expires_at) : "Never"}</td>
                    <td className="px-4 py-3 text-right">
                      <button className="btn !py-1 text-xs" disabled={busy} onClick={() => void revoke(t.id)}>Revoke</button>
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

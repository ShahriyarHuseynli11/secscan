import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client";
import { useAuth } from "../lib/auth";
import { githubUrlProblem } from "../lib/format";
import { errorMessage } from "../lib/hooks";

const EXAMPLES = ["https://github.com/OWASP/NodeGoat", "https://github.com/digininja/DVWA", "https://github.com/WebGoat/WebGoat"];

export default function ScanForm() {
  const { authMode, user, can } = useAuth();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();

  if (authMode === "on" && !can("analyst")) {
    return (
      <p className="w-full max-w-3xl rounded-xl border border-ink-500 bg-ink-800/60 px-5 py-4 text-sm text-mute">
        Signed in as <span className="font-mono text-paper">{user?.username}</span> ({user?.role}). The{" "}
        <span className="font-mono text-paper">analyst</span> role is required to start new scans; you can browse existing results in History.
      </p>
    );
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = githubUrlProblem(url);
    if (problem) return setError(problem);
    setError(null);
    setBusy(true);
    try {
      const scan = await api.createScan(url.trim());
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="w-full max-w-3xl">
      <label htmlFor="repo-url" className="label mb-2 block">Public GitHub repository</label>
      <div className="flex flex-col gap-3 sm:flex-row">
        <input
          id="repo-url" className="input !py-3.5 font-mono !text-[15px]" placeholder="https://github.com/owner/repo"
          value={url} onChange={(e) => setUrl(e.target.value)} spellCheck={false} autoComplete="off" autoFocus
          aria-invalid={error ? true : undefined} aria-describedby={error ? "url-error" : undefined}
        />
        <button className="btn btn-primary !px-7 !py-3.5 !text-[15px]" disabled={busy}>
          {busy ? "Starting…" : "Run scan →"}
        </button>
      </div>
      {error && <p id="url-error" role="alert" className="mt-2 text-sm text-sev-critical">{error}</p>}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <span className="label">Try</span>
        {EXAMPLES.map((ex) => (
          <button key={ex} type="button" className="chip normal-case tracking-normal" onClick={() => { setUrl(ex); setError(null); }}>
            {ex.replace("https://github.com/", "")}
          </button>
        ))}
      </div>
    </form>
  );
}

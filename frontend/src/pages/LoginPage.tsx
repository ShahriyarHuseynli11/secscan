import { FormEvent, useState } from "react";
import { useAuth } from "../lib/auth";
import { errorMessage } from "../lib/hooks";

export default function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(username.trim(), password);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto mt-16 w-full max-w-md animate-rise">
      <p className="label mb-3">Sign in required</p>
      <h1 className="text-4xl font-bold tracking-tight">Welcome back.</h1>
      <p className="mt-3 text-mute">This SecScan server requires an account. Ask an administrator to create one for you.</p>
      <form onSubmit={submit} className="panel mt-8 space-y-4 p-6" noValidate>
        <div>
          <label htmlFor="username" className="label mb-1.5 block">Username</label>
          <input id="username" className="input" autoComplete="username" autoFocus value={username}
            onChange={(e) => setUsername(e.target.value)} maxLength={64} />
        </div>
        <div>
          <label htmlFor="password" className="label mb-1.5 block">Password</label>
          <input id="password" type="password" className="input" autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} maxLength={300} />
        </div>
        {error && <p role="alert" className="text-sm text-sev-critical">{error}</p>}
        <button className="btn btn-primary w-full !py-3" disabled={busy || !username || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </div>
  );
}

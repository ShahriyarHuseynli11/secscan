import { Link, NavLink, Outlet } from "react-router-dom";
import { apiDocsUrl } from "../api/client";
import LoginPage from "../pages/LoginPage";
import { useAuth } from "../lib/auth";
import { ErrorNote, Skeleton } from "./ui";

function Logo() {
  return (
    <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 4 5 8.5v7.5c0 6 4.6 10.4 11 12 6.4-1.6 11-6 11-12V8.5L16 4Z" fill="none" stroke="#c8ff4d" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="m11 16.2 3.5 3.5 6.5-6.9" fill="none" stroke="#c8ff4d" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

const navClass = ({ isActive }: { isActive: boolean }) =>
  `rounded-md px-3 py-1.5 text-sm transition-colors ${isActive ? "bg-ink-700 text-paper" : "text-mute hover:text-paper"}`;

export default function Layout() {
  const { loading, error, authMode, user, logout, retry } = useAuth();
  const needsLogin = !loading && !error && authMode === "on" && !user;

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b border-ink-600/70 bg-ink-900/75 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-3">
          <Link to="/" className="flex items-center gap-2.5">
            <Logo />
            <span className="text-[17px] font-bold tracking-tight">
              Sec<span className="text-acid">Scan</span>
            </span>
          </Link>
          <nav className="flex items-center gap-1" aria-label="Main">
            {!needsLogin && !error && (
              <>
                <NavLink to="/" end className={navClass}>Scan</NavLink>
                <NavLink to="/history" className={navClass}>History</NavLink>
                <NavLink to="/triage" className={navClass}>Triage</NavLink>
                {user && <NavLink to="/tokens" className={navClass}>Tokens</NavLink>}
              </>
            )}
            <a href={apiDocsUrl} target="_blank" rel="noreferrer" className="rounded-md px-3 py-1.5 text-sm text-mute hover:text-paper">
              API docs ↗
            </a>
            {user && (
              <div className="ml-2 flex items-center gap-2 border-l border-ink-600 pl-3">
                <span className="font-mono text-xs text-mute" title={`Signed in as ${user.username}`}>
                  {user.username} <span className="text-faint">· {user.role}</span>
                </span>
                <button className="btn !px-2.5 !py-1 text-xs" onClick={() => void logout()}>Sign out</button>
              </div>
            )}
          </nav>
        </div>
      </header>
      <main className="mx-auto w-full max-w-7xl flex-1 px-5 py-8">
        {loading ? <Skeleton className="h-40" /> : error ? <ErrorNote onRetry={retry}>{error}</ErrorNote> : needsLogin ? <LoginPage /> : <Outlet />}
      </main>
      <footer className="border-t border-ink-600/60 py-5 text-center font-mono text-[11px] uppercase tracking-[0.14em] text-faint">
        Static analysis only · scanned code is never executed
      </footer>
    </div>
  );
}

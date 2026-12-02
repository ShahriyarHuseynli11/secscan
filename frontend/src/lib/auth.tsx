import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { UNAUTHORIZED_EVENT, api } from "../api/client";
import { errorMessage } from "./hooks";
import type { AuthUser, Role } from "./types";

const RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };

interface AuthState {
  loading: boolean;
  error: string | null;
  authMode: "off" | "on";
  user: AuthUser | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  retry: () => void;
  /** True only when sign-in is enabled AND the user has at least this role (anonymous users can't triage). */
  can: (role: Role) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [authMode, setAuthMode] = useState<"off" | "on">("off");
  const [user, setUser] = useState<AuthUser | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    api.me()
      .then((me) => { if (alive) { setAuthMode(me.auth_mode); setUser(me.user); } })
      .catch((err) => { if (alive) setError(errorMessage(err)); })
      .finally(() => alive && setLoading(false));
    const expired = () => { setAuthMode("on"); setUser(null); }; // any 401 means auth is required and session is gone
    window.addEventListener(UNAUTHORIZED_EVENT, expired);
    return () => { alive = false; window.removeEventListener(UNAUTHORIZED_EVENT, expired); };
  }, [tick]);

  const retry = useCallback(() => setTick((t) => t + 1), []);

  const login = useCallback(async (username: string, password: string) => {
    const me = await api.login(username, password);
    setError(null);
    setAuthMode(me.auth_mode);
    setUser(me.user);
  }, []);

  const logout = useCallback(async () => {
    await api.logout().catch(() => undefined);
    setUser(null);
  }, []);

  const can = useCallback((role: Role) => authMode === "on" && !!user && RANK[user.role] >= RANK[role], [authMode, user]);
  const value = useMemo(
    () => ({ loading, error, authMode, user, login, logout, retry, can }),
    [loading, error, authMode, user, login, logout, retry, can],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

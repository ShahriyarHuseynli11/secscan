import type {
  ApiToken, ApiTokenCreated, Compare, Finding, FindingFilters, Me, Page, RepositoryRow, Scan, Summary,
  TriageDecision, TriageStatus,
} from "../lib/types";

const BASE = (import.meta.env.VITE_API_URL ?? "").replace(/\/+$/, "");
const CREDENTIALS: RequestCredentials = BASE ? "include" : "same-origin";

export const apiDocsUrl = `${BASE}/docs`;

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function messageFrom(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => (d as { msg?: string }).msg ?? "Invalid input").join("; ");
  }
  if (status === 429) return "Too many requests - please wait a minute and try again.";
  return `Request failed (${status}).`;
}

export const UNAUTHORIZED_EVENT = "secscan:unauthorized";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(BASE + path, {
      credentials: CREDENTIALS, // the session cookie is HttpOnly: scripts never see it
      ...init,
      // Custom header on every call: cross-site forms cannot set it, so cookie-authenticated writes need it (CSRF).
      headers: { "Content-Type": "application/json", "X-Requested-With": "SecScan", ...init?.headers },
    });
  } catch {
    throw new ApiError(0, "Cannot reach the SecScan server. Is the backend running?");
  }
  const body = await res.json().catch(() => null);
  if (res.status === 401 && path !== "/api/auth/login") {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT)); // session expired: show the login page
  }
  if (!res.ok) throw new ApiError(res.status, messageFrom(body, res.status));
  return body as T;
}

function filenameFromDisposition(header: string | null, fallback: string): string {
  const m = header?.match(/filename="([^"]+)"/);
  return m?.[1] || fallback;
}

async function downloadReport(id: number, fmt: "json" | "csv" | "pdf"): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/api/scans/${id}/report.${fmt}`, {
      credentials: CREDENTIALS,
      headers: { "X-Requested-With": "SecScan" },
    });
  } catch {
    throw new ApiError(0, "Cannot reach the SecScan server. Is the backend running?");
  }
  if (res.status === 401) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new ApiError(res.status, messageFrom(body, res.status));
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filenameFromDisposition(res.headers.get("content-disposition"), `secscan-scan${id}.${fmt}`);
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type Param = string | number | string[] | undefined;

function qs(params: Record<string, Param>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === "" || (Array.isArray(v) && v.length === 0)) continue;
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, x));
    else sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export const PAGE_SIZE = 25;

export const api = {
  createScan: (url: string) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ url }) }),
  getScan: (id: number) => request<Scan>(`/api/scans/${id}`),
  listScans: (p: { repo?: string; limit?: number; offset?: number } = {}) =>
    request<Page<Scan>>(`/api/scans${qs(p)}`),
  repositories: () => request<RepositoryRow[]>("/api/repositories"),
  summary: (id: number, includeSuppressed = false) =>
    request<Summary>(`/api/scans/${id}/summary${includeSuppressed ? "?include_suppressed=true" : ""}`),
  findings: (id: number, f: FindingFilters) =>
    request<Page<Finding>>(
      `/api/scans/${id}/findings${qs({
        severity: f.severity, tool: f.tool, file: f.file, cwe: f.cwe, owasp: f.owasp, q: f.q,
        min_confidence: f.minConfidence, tag: f.tag, triage: f.triage,
        sort_by: f.sortBy, sort_dir: f.sortDir, limit: PAGE_SIZE, offset: f.page * PAGE_SIZE,
      })}`,
    ),
  finding: (scanId: number, findingId: number) =>
    request<Finding>(`/api/scans/${scanId}/findings/${findingId}`),
  compare: (base: number, target: number) => request<Compare>(`/api/compare${qs({ base, target })}`),
  // --- authentication & tokens
  me: () => request<Me>("/api/auth/me"),
  login: (username: string, password: string) =>
    request<Me>("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  logout: () => request<null>("/api/auth/logout", { method: "POST" }),
  listTokens: () => request<ApiToken[]>("/api/auth/tokens"),
  createToken: (name: string, expires_in_days?: number) =>
    request<ApiTokenCreated>("/api/auth/tokens", { method: "POST", body: JSON.stringify({ name, expires_in_days }) }),
  revokeToken: (id: number) => request<null>(`/api/auth/tokens/${id}`, { method: "DELETE" }),
  // --- triage
  triage: (scanId: number, findingId: number, body: { status: TriageStatus; reason: string; expires_in_days?: number }) =>
    request<Finding>(`/api/scans/${scanId}/findings/${findingId}/triage`, { method: "POST", body: JSON.stringify(body) }),
  revokeTriage: (scanId: number, findingId: number) =>
    request<Finding>(`/api/scans/${scanId}/findings/${findingId}/triage`, { method: "DELETE" }),
  triageDecisions: (repo: string, includeInactive = false) =>
    request<TriageDecision[]>(`/api/triage${qs({ repo, include_inactive: includeInactive ? "true" : undefined })}`),
  reportUrl: (id: number, fmt: "json" | "csv" | "pdf") => `${BASE}/api/scans/${id}/report.${fmt}`,
  downloadReport,
};

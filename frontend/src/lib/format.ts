import type { Severity } from "./types";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

// Class names are written out in full so Tailwind's scanner can see them.
export const SEV: Record<Severity, { label: string; hex: string; text: string; bg: string; border: string; bar: string }> = {
  CRITICAL: { label: "Critical", hex: "#ff4d6d", text: "text-sev-critical", bg: "bg-sev-critical/10", border: "border-sev-critical/40", bar: "bg-sev-critical" },
  HIGH: { label: "High", hex: "#ff9248", text: "text-sev-high", bg: "bg-sev-high/10", border: "border-sev-high/40", bar: "bg-sev-high" },
  MEDIUM: { label: "Medium", hex: "#f5c542", text: "text-sev-medium", bg: "bg-sev-medium/10", border: "border-sev-medium/40", bar: "bg-sev-medium" },
  LOW: { label: "Low", hex: "#4da3ff", text: "text-sev-low", bg: "bg-sev-low/10", border: "border-sev-low/40", bar: "bg-sev-low" },
};

export function scoreColor(score: number | null): string {
  if (score === null) return "#5d6675";
  if (score >= 90) return "#c8ff4d";
  if (score >= 80) return "#7ee787";
  if (score >= 65) return "#f5c542";
  if (score >= 50) return "#ff9248";
  return "#ff4d6d";
}

/** Client-side hint only - the server is the authority (see backend url_validator). */
const GITHUB_RE =
  /^https:\/\/github\.com\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}\/?$/;

export function githubUrlProblem(raw: string): string | null {
  const url = raw.trim();
  if (!url) return "Paste a GitHub repository URL.";
  if (!url.startsWith("https://")) return "The URL must start with https://";
  if (!url.startsWith("https://github.com/")) return "Only github.com repositories are supported.";
  if (!GITHUB_RE.test(url)) return "Use the form https://github.com/<owner>/<repo>";
  return null;
}

/** References come from untrusted metadata: only ever link http(s) URLs (never javascript:). */
export function safeHttpUrl(value: string): string | null {
  try {
    const u = new URL(value);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null;
  } catch {
    return null;
  }
}

export function fmtNumber(n: number): string {
  return new Intl.NumberFormat("en").format(n);
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function fmtDuration(seconds: number | null): string {
  if (seconds === null) return "-";
  return seconds < 60 ? `${seconds.toFixed(1)}s` : `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
}

export function fmtDate(iso: string | null): string {
  if (!iso) return "-";
  return new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" }).format(new Date(iso));
}

export function timeAgo(iso: string): string {
  const diff = (new Date(iso).getTime() - Date.now()) / 1000;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  if (abs < 60) return rtf.format(Math.round(diff), "second");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  if (abs < 604800) return rtf.format(Math.round(diff / 86400), "day");
  return fmtDate(iso);
}

export function cweNumber(cwe: string | null): string | null {
  const m = cwe?.match(/(\d+)/);
  return m ? m[1] : null;
}

export function truncateStart(path: string, max = 38): string {
  return path.length <= max ? path : "…" + path.slice(path.length - (max - 1));
}

/** Link to the exact line on GitHub (repo.url is validated server-side). */
export function githubBlobUrl(repoUrl: string, sha: string | null, file: string, line: number | null): string | null {
  if (!sha) return null;
  const path = file.split("/").map(encodeURIComponent).join("/");
  return `${repoUrl}/blob/${encodeURIComponent(sha)}/${path}${line ? `#L${line}` : ""}`;
}

/** Context tags that adjust or annotate a finding's confidence (kept in sync with backend normalizer/context.py). */
export const TAG_INFO: Record<string, { label: string; hint: string; effect: "lower" | "raise" | "info" }> = {
  "dev-dependency": { label: "dev dependency", effect: "lower", hint: "Only needed for development or builds, so it rarely reaches production." },
  "import-only": { label: "import only", effect: "lower", hint: "Flags an import, not a dangerous call. Informational." },
  "unpinned-range": { label: "version from range", effect: "lower", hint: "No lockfile was found, so the version was inferred from a range; the installed version may differ." },
  "test-code": { label: "test code", effect: "lower", hint: "Found in test, fixture or mock code." },
  "example-code": { label: "example / docs", effect: "lower", hint: "Found in example, sample or documentation files." },
  corroborated: { label: "confirmed by 2+ tools", effect: "raise", hint: "Two or more different analyzers reported this same issue, which raises confidence." },
  "taint-confirmed": { label: "taint confirmed", effect: "raise", hint: "Semgrep traced attacker-controlled input from a source to this sink (see the data flow)." },
  "transitive-dependency": { label: "transitive", effect: "info", hint: "Not a direct dependency: it is pulled in by another package." },
};

export function tagLabel(tag: string): string {
  return TAG_INFO[tag]?.label ?? tag;
}

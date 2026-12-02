export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type ScanStatus = "queued" | "cloning" | "analyzing" | "completed" | "failed";

export interface SeverityCounts { critical: number; high: number; medium: number; low: number }
export interface RepositoryRef { id: number; full_name: string; url: string }
export interface AnalyzerStatus {
  tool: string;
  status: "ok" | "skipped" | "error";
  message: string | null;
  duration_seconds: number;
  findings: number;
}

export interface Scan {
  id: number;
  repository: RepositoryRef;
  status: ScanStatus;
  error: string | null;
  commit_sha: string | null;
  branch: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  files_scanned: number;
  total_lines: number;
  size_bytes: number;
  languages: Record<string, number>;
  analyzers: AnalyzerStatus[];
  policy: Record<string, unknown>;
  counts: SeverityCounts; // open findings only (triaged ones excluded)
  total_findings: number; // everything stored, including triaged
  suppressed_count: number;
  score: number | null; // excludes triaged findings
  raw_score: number | null; // as detected, before triage
  grade: string | null;
}

export type TriageStatus = "false_positive" | "accepted_risk";
export interface TriageInfo {
  id: number;
  status: TriageStatus;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string | null;
}
export interface TriageDecision extends TriageInfo {
  group_key: string;
  rule_id: string;
  file: string;
  title: string;
  severity: Severity;
  fingerprint: string;
  active: boolean;
  revoked_at: string | null;
  revoked_by: string | null;
}
export interface TraceStep { kind: "source" | "propagation" | "sink"; file: string; line: number | null; code: string }
export interface Corroboration { tool: string; rule_id: string; severity: Severity }

export type Role = "viewer" | "analyst" | "admin";
export interface AuthUser { username: string; role: Role }
export interface Me { auth_mode: "off" | "on"; user: AuthUser | null }
export interface ApiToken {
  id: number;
  name: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
}
export interface ApiTokenCreated extends ApiToken {
  token: string;
}

export interface Page<T> { items: T[]; total: number; limit: number; offset: number }

export interface Finding {
  id: number;
  scan_id: number;
  tool: string;
  rule_id: string;
  severity: Severity;
  title: string;
  description: string;
  cwe: string | null;
  owasp: string | null;
  file: string;
  line: number | null;
  end_line: number | null;
  code_snippet: string;
  snippet_start_line: number | null;
  remediation: string;
  confidence: "HIGH" | "MEDIUM" | "LOW" | null;
  tags: string[];
  trace: TraceStep[];
  corroboration: Corroboration[];
  references: string[];
  fingerprint: string;
  triage: TriageInfo | null;
}

export interface FileStat { file: string; count: number; critical: number; high: number; medium: number; low: number }
export interface Summary {
  scan: Scan;
  severity_counts: Record<Severity, number>;
  tool_counts: Record<string, number>;
  top_files: FileStat[];
  cwe_breakdown: { cwe: string | null; count: number }[];
  owasp_breakdown: { owasp: string | null; count: number }[];
}

export interface Compare {
  base: Scan;
  target: Scan;
  score_delta: number | null;
  counts_delta: SeverityCounts;
  new_count: number;
  fixed_count: number;
  unchanged_count: number;
  new: Finding[];
  fixed: Finding[];
  unchanged: Finding[];
  truncated: boolean;
}

export interface RepositoryRow {
  id: number;
  full_name: string;
  url: string;
  scan_count: number;
  latest_scan_id: number | null;
  latest_score: number | null;
  latest_status: ScanStatus | null;
  last_scanned_at: string | null;
}

export interface FindingFilters {
  severity: Severity[];
  tool: string[];
  file: string;
  cwe: string;
  owasp: string;
  q: string;
  minConfidence: "" | "MEDIUM" | "HIGH";
  tag: string;
  triage: "open" | "suppressed" | "all";
  sortBy: "severity" | "tool" | "file" | "line" | "cwe" | "owasp" | "rule";
  sortDir: "asc" | "desc";
  page: number;
}

export const EMPTY_FILTERS: FindingFilters = {
  severity: [], tool: [], file: "", cwe: "", owasp: "", q: "", minConfidence: "", tag: "", triage: "open", sortBy: "severity", sortDir: "desc", page: 0,
};

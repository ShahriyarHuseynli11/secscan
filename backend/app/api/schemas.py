"""Pydantic request/response models (these drive the auto-generated /docs)."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.core.scoring import grade_for
from app.db.models import Scan


class ScanCreate(BaseModel):
    url: str = Field(..., max_length=300, examples=["https://github.com/OWASP/NodeGoat"],
                     description="Public GitHub repository URL (https://github.com/<owner>/<repo>).")


class RepositoryRef(BaseModel):
    id: int
    full_name: str
    url: str


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class AnalyzerStatus(BaseModel):
    tool: str
    status: str = Field(description="ok | skipped | error")
    message: str | None = None
    duration_seconds: float = 0
    findings: int = 0


class ScanOut(BaseModel):
    id: int
    repository: RepositoryRef
    status: str = Field(description="queued | cloning | analyzing | completed | failed")
    error: str | None = None
    commit_sha: str | None = None
    branch: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    files_scanned: int = 0
    total_lines: int = 0
    size_bytes: int = 0
    languages: dict[str, int] = {}
    analyzers: list[AnalyzerStatus] = []
    policy: dict = Field(default={}, description="Server policy this scan ran under")
    counts: SeverityCounts = SeverityCounts()  # open findings only (triaged ones excluded)
    total_findings: int = 0  # everything stored, including triaged findings
    suppressed_count: int = 0
    score: int | None = Field(default=None, ge=0, le=100, description="Excludes triaged findings")
    raw_score: int | None = Field(default=None, ge=0, le=100, description="Score as detected, before triage")
    grade: str | None = None


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int
    limit: int
    offset: int


class RepositoryOut(BaseModel):
    id: int
    full_name: str
    url: str
    scan_count: int
    latest_scan_id: int | None = None
    latest_score: int | None = None
    latest_status: str | None = None
    last_scanned_at: datetime | None = None


class TriageInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    status: str = Field(description="false_positive | accepted_risk")
    reason: str
    created_by: str
    created_at: datetime
    expires_at: datetime | None = None


class TriageOut(TriageInfo):
    group_key: str
    rule_id: str
    file: str
    title: str
    severity: str
    fingerprint: str
    active: bool = True
    revoked_at: datetime | None = None
    revoked_by: str | None = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    tool: str
    rule_id: str
    severity: str
    title: str
    description: str
    cwe: str | None = None
    owasp: str | None = None
    file: str
    line: int | None = None
    end_line: int | None = None
    code_snippet: str
    snippet_start_line: int | None = None
    remediation: str
    confidence: str | None = Field(default=None, description="HIGH | MEDIUM | LOW: how likely the finding is real and relevant")
    tags: list[str] = Field(default=[], description="Context signals that changed confidence, e.g. dev-dependency, corroborated")
    trace: list[dict] = Field(default=[], description="Taint data flow: [{kind: source|propagation|sink, file, line, code}]")
    corroboration: list[dict] = Field(default=[], description="Other tools that reported the same issue")
    references: list[str] = []
    fingerprint: str
    triage: TriageInfo | None = Field(default=None, description="Active decision, if the finding was triaged")


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class FileStat(BaseModel):
    file: str
    count: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class CweStat(BaseModel):
    cwe: str | None
    count: int


class OwaspStat(BaseModel):
    owasp: str | None
    count: int


class ScanSummary(BaseModel):
    scan: ScanOut
    severity_counts: dict[str, int]
    tool_counts: dict[str, int]
    top_files: list[FileStat]
    cwe_breakdown: list[CweStat]
    owasp_breakdown: list[OwaspStat]


class CompareOut(BaseModel):
    base: ScanOut
    target: ScanOut
    score_delta: int | None = None
    counts_delta: SeverityCounts
    new_count: int
    fixed_count: int
    unchanged_count: int
    new: list[FindingOut]
    fixed: list[FindingOut]
    unchanged: list[FindingOut]
    truncated: bool = False


class Health(BaseModel):
    status: str = "ok"
    version: str


def scan_to_out(scan: Scan) -> ScanOut:
    duration = None
    if scan.started_at and scan.finished_at:
        duration = round((scan.finished_at - scan.started_at).total_seconds(), 2)
    repo = scan.repository
    return ScanOut(
        id=scan.id,
        repository=RepositoryRef(id=repo.id, full_name=repo.full_name, url=repo.url),
        status=scan.status, error=scan.error, commit_sha=scan.commit_sha, branch=scan.branch,
        created_at=scan.created_at, started_at=scan.started_at, finished_at=scan.finished_at,
        duration_seconds=duration, files_scanned=scan.files_scanned, total_lines=scan.total_lines,
        size_bytes=scan.size_bytes, languages=scan.languages or {},
        analyzers=[AnalyzerStatus(**a) for a in (scan.analyzer_results or [])],
        policy=scan.policy or {},
        counts=SeverityCounts(critical=scan.critical_count, high=scan.high_count,
                              medium=scan.medium_count, low=scan.low_count),
        total_findings=scan.total_findings, suppressed_count=scan.suppressed_count or 0,
        score=scan.score, raw_score=scan.raw_score,
        grade=grade_for(scan.score) if scan.status == "completed" else None,
    )

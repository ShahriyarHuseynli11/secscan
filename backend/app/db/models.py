"""SQLAlchemy models: repositories -> scans -> findings."""
from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, TypeDecorator,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Store UTC; always return timezone-aware datetimes (SQLite drops tzinfo)."""
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value is not None else None


class Base(DeclarativeBase):
    pass


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    CLONING = "cloning"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"

    @property
    def is_terminal(self) -> bool:
        return self in (ScanStatus.COMPLETED, ScanStatus.FAILED)


ACTIVE_STATUSES = (ScanStatus.QUEUED.value, ScanStatus.CLONING.value, ScanStatus.ANALYZING.value)


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(200), unique=True, index=True)  # lower(owner/name)
    owner: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(150))
    url: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_scanned_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="repository", cascade="all, delete-orphan", order_by="Scan.id.desc()"
    )

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default=ScanStatus.QUEUED.value, index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    total_lines: Mapped[int] = mapped_column(Integer, default=0)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    languages: Mapped[dict] = mapped_column(JSON, default=dict)
    # [{tool, status: ok|skipped|error, message, duration_seconds, findings}]
    analyzer_results: Mapped[list] = mapped_column(JSON, default=list)
    policy: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")  # policy this scan ran under

    # Denormalised counters so history/list views don't need to aggregate findings.
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    low_count: Mapped[int] = mapped_column(Integer, default=0)
    total_findings: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)  # effective: excludes triaged findings
    raw_score: Mapped[int | None] = mapped_column(Integer, nullable=True)  # as detected, before triage
    suppressed_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    triage_computed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    repository: Mapped[Repository] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))

    tool: Mapped[str] = mapped_column(String(20))
    rule_id: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(10))
    severity_rank: Mapped[int] = mapped_column(Integer)  # for correct ORDER BY
    title: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[str | None] = mapped_column(String(20), nullable=True)
    owasp: Mapped[str | None] = mapped_column(String(80), nullable=True)
    file: Mapped[str] = mapped_column(String(1000))
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    code_snippet: Mapped[str] = mapped_column(Text, default="")
    snippet_start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    remediation: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[str | None] = mapped_column(String(10), nullable=True)
    tags: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    trace: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    corroboration: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    merged_fingerprints: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    references: Mapped[list] = mapped_column(JSON, default=list, server_default="[]")
    fingerprint: Mapped[str] = mapped_column(String(32), index=True)
    # Active triage decision covering this finding (resolved over ALL its fingerprints by crud.recompute_scan_triage)
    triage_decision_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)

    scan: Mapped[Scan] = relationship(back_populates="findings")

    __table_args__ = (
        Index("ix_findings_scan_sev", "scan_id", "severity_rank"),
        Index("ix_findings_scan_tool", "scan_id", "tool"),
        Index("ix_findings_scan_file", "scan_id", "file"),
        Index("ix_findings_scan_cwe", "scan_id", "cwe"),
    )


# ----------------------------------------------------------------------------- auth + triage
class Role(str, enum.Enum):
    VIEWER = "viewer"    # read everything
    ANALYST = "analyst"  # + start scans, triage findings
    ADMIN = "admin"      # + same as analyst (user management is done with the CLI)


ROLE_RANK = {Role.VIEWER.value: 1, Role.ANALYST.value: 2, Role.ADMIN.value: 3}


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # stored lower-case
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(10), default=Role.VIEWER.value)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class UserSession(Base):
    """Browser session. Only a SHA-256 of the cookie token is stored."""
    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class ApiToken(Base):
    """Long-lived bearer token for scripts / CI. Only a SHA-256 of the token is stored."""
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class TriageStatus(str, enum.Enum):
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"


class TriageDecision(Base):
    """A human decision about a finding, keyed by (repository, fingerprint).

    Stored server-side only (never in the scanned repo). Rows are never deleted: revoking sets
    ``revoked_at`` so there is an audit trail. A finding merged from several tools gets one row per
    fingerprint, sharing a ``group_key``, so the decision survives if one tool is unavailable later.
    """
    __tablename__ = "triage_decisions"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(Text)
    group_key: Mapped[str] = mapped_column(String(32), index=True)
    # snapshot of what was decided on, for the review page
    rule_id: Mapped[str] = mapped_column(String(300), default="")
    file: Mapped[str] = mapped_column(String(1000), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    severity: Mapped[str] = mapped_column(String(10), default="")
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (Index("ix_triage_repo_fp", "repository_id", "fingerprint"),)

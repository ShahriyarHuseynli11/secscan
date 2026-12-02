"""Database operations. All queries are parameterised; sort columns come from a whitelist."""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Sequence

from sqlalchemy import String, and_, case, cast, delete, exists, func, insert, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.core.url_validator import ParsedRepo
from app.core.scoring import compute_score
from app.db.models import ACTIVE_STATUSES, Finding, Repository, Scan, ScanStatus, TriageDecision, utcnow
from app.normalizer.schema import SEVERITY_RANK, NormalizedFinding, Severity

_triage_lock = threading.RLock()
_queue_lock = threading.Lock()


class QueueFullError(Exception):
    """Raised when the scan queue has reached ``max_queued_scans``."""

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SORT_COLUMNS = {
    "severity": Finding.severity_rank,
    "tool": Finding.tool,
    "file": Finding.file,
    "line": Finding.line,
    "cwe": Finding.cwe,
    "owasp": Finding.owasp,
    "rule": Finding.rule_id,
}
MAX_PAGE_SIZE = 500


# ------------------------------------------------------------------ repositories
def get_or_create_repository(db: Session, parsed: ParsedRepo) -> Repository:
    repo = db.scalar(select(Repository).where(Repository.key == parsed.key))
    if repo is None:
        repo = Repository(key=parsed.key, owner=parsed.owner, name=parsed.name, url=parsed.html_url)
        db.add(repo)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            repo = db.scalar(select(Repository).where(Repository.key == parsed.key))
            assert repo is not None
    return repo


def get_repository_by_key(db: Session, key: str) -> Repository | None:
    return db.scalar(select(Repository).where(Repository.key == key.lower()))


def list_repositories(db: Session) -> list[dict[str, Any]]:
    """Repositories with scan count and the latest scan's id/score."""
    rows = db.execute(
        select(Repository, func.count(Scan.id), func.max(Scan.id))
        .outerjoin(Scan, Scan.repository_id == Repository.id)
        .group_by(Repository.id)
        .order_by(func.max(Scan.id).desc())
    ).all()
    latest_ids = [latest_id for _, _, latest_id in rows if latest_id]
    latest_by_id: dict[int, Scan] = {}
    if latest_ids:
        latest_scans = list(db.scalars(select(Scan).where(Scan.id.in_(latest_ids))).all())
        refresh_expired_triage(db, latest_scans)
        latest_by_id = {s.id: s for s in latest_scans}
    out = []
    for repo, scan_count, latest_id in rows:
        latest = latest_by_id.get(latest_id) if latest_id else None
        out.append({
            "id": repo.id, "full_name": repo.full_name, "url": repo.url, "scan_count": scan_count,
            "latest_scan_id": latest_id, "latest_score": latest.score if latest else None,
            "latest_status": latest.status if latest else None,
            "last_scanned_at": repo.last_scanned_at,
        })
    return out


# ------------------------------------------------------------------ scans
def create_scan(db: Session, repo: Repository) -> Scan:
    scan = Scan(repository_id=repo.id, status=ScanStatus.QUEUED.value)
    db.add(scan)
    db.commit()
    return scan


def queue_scan(db: Session, parsed: ParsedRepo, *, max_queued: int) -> tuple[Scan, bool]:
    """Atomically reuse an active scan or enqueue a new one without leaving orphaned repos on 503."""
    with _queue_lock:
        existing_repo = db.scalar(select(Repository).where(Repository.key == parsed.key))
        if existing_repo is not None:
            active = find_active_scan(db, existing_repo)
            if active is not None:
                return active, False
        if count_active_scans(db) >= max_queued:
            raise QueueFullError("The scanner is busy. Please try again in a few minutes.")
        repo = existing_repo or get_or_create_repository(db, parsed)
        scan = create_scan(db, repo)
        return scan, True


def find_active_scan(db: Session, repo: Repository) -> Scan | None:
    """A scan for this repo that is still queued/running (avoid duplicate work)."""
    return db.scalar(
        select(Scan).where(Scan.repository_id == repo.id, Scan.status.in_(ACTIVE_STATUSES))
        .order_by(Scan.id.desc()).limit(1)
    )


def count_active_scans(db: Session) -> int:
    return db.scalar(select(func.count(Scan.id)).where(Scan.status.in_(ACTIVE_STATUSES))) or 0


def get_scan(db: Session, scan_id: int) -> Scan | None:
    return db.scalar(select(Scan).options(joinedload(Scan.repository)).where(Scan.id == scan_id))


def list_scans(
    db: Session, *, repo_key: str | None = None, limit: int = 50, offset: int = 0
) -> tuple[list[Scan], int]:
    limit = max(1, min(limit, MAX_PAGE_SIZE))
    stmt = select(Scan).options(joinedload(Scan.repository))
    count_stmt = select(func.count(Scan.id))
    if repo_key:
        stmt = stmt.join(Repository).where(Repository.key == repo_key.lower())
        count_stmt = count_stmt.join(Repository).where(Repository.key == repo_key.lower())
    total = db.scalar(count_stmt) or 0
    items = db.scalars(stmt.order_by(Scan.id.desc()).limit(limit).offset(max(0, offset))).all()
    return list(items), total


def update_scan(db: Session, scan_id: int, **fields: Any) -> None:
    db.execute(update(Scan).where(Scan.id == scan_id).values(**fields))
    db.commit()


def mark_scan_failed(db: Session, scan_id: int, message: str) -> None:
    update_scan(db, scan_id, status=ScanStatus.FAILED.value, error=message[:500], finished_at=utcnow())


def fail_interrupted_scans(db: Session) -> int:
    """On startup: scans left running by a previous process can never finish."""
    result = db.execute(
        update(Scan).where(Scan.status.in_(ACTIVE_STATUSES))
        .values(status=ScanStatus.FAILED.value, error="Interrupted by a server restart.", finished_at=utcnow())
    )
    db.commit()
    return result.rowcount or 0


def delete_scan(db: Session, scan_id: int) -> bool:
    scan = db.get(Scan, scan_id)
    if scan is None:
        return False
    db.execute(delete(Finding).where(Finding.scan_id == scan_id))
    db.delete(scan)
    db.commit()
    return True


def save_results(
    db: Session,
    scan_id: int,
    findings: Sequence[NormalizedFinding],
    *,
    files_scanned: int,
    total_lines: int,
    size_bytes: int,
    languages: dict[str, int],
    analyzer_results: list[dict[str, Any]],
    score: int,
    policy: dict[str, Any] | None = None,
) -> None:
    """Persist findings (with active triage already applied) and mark the scan completed in one transaction."""
    with _triage_lock:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        repo_id = scan.repository_id
        now = utcnow()
        decisions = _active_by_fingerprint(db, repo_id, now)

        rows: list[dict[str, Any]] = []
        counts = {s: 0 for s in SEVERITY_ORDER}
        open_pairs: list[tuple[str, str | None]] = []
        suppressed = 0
        for f in findings:
            best = None
            for candidate in (f.fingerprint, *(f.merged_fingerprints or [])):
                d = decisions.get(candidate)
                if d is not None and (best is None or d.id > best.id):
                    best = d
            row = _finding_row(scan_id, f)
            row["triage_decision_id"] = best.id if best else None
            rows.append(row)
            if best is None:
                open_pairs.append((f.severity.value, f.confidence))
                if f.severity.value in counts:
                    counts[f.severity.value] += 1
            else:
                suppressed += 1

        effective_score = compute_score(open_pairs, total_lines) if suppressed else score
        try:
            if rows:
                for i in range(0, len(rows), 500):  # chunk: SQLite variable limits
                    db.execute(insert(Finding), rows[i:i + 500])
            db.execute(update(Scan).where(Scan.id == scan_id).values(
                status=ScanStatus.COMPLETED.value, finished_at=now, error=None,
                files_scanned=files_scanned, total_lines=total_lines, size_bytes=size_bytes,
                languages=languages, analyzer_results=analyzer_results, policy=policy or {},
                critical_count=counts["CRITICAL"], high_count=counts["HIGH"],
                medium_count=counts["MEDIUM"], low_count=counts["LOW"],
                total_findings=len(findings), score=effective_score, raw_score=score,
                suppressed_count=suppressed, triage_computed_at=now,
            ))
            db.execute(update(Repository).where(Repository.id == repo_id).values(last_scanned_at=now))
            db.commit()
        except Exception:
            db.rollback()
            raise


def _finding_row(scan_id: int, f: NormalizedFinding) -> dict[str, Any]:
    return {
        "scan_id": scan_id, "tool": f.tool.value, "rule_id": f.rule_id[:300],
        "severity": f.severity.value, "severity_rank": SEVERITY_RANK[f.severity],
        "title": f.title[:300], "description": f.description, "cwe": f.cwe, "owasp": f.owasp,
        "file": f.file[:1000], "line": f.line, "end_line": f.end_line,
        "code_snippet": f.code_snippet, "snippet_start_line": f.snippet_start_line,
        "remediation": f.remediation, "confidence": f.confidence, "tags": f.tags, "trace": f.trace,
        "corroboration": f.corroboration, "merged_fingerprints": f.merged_fingerprints, "references": f.references,
        "fingerprint": f.fingerprint,
    }


# ------------------------------------------------------------------ findings
@dataclass
class FindingFilters:
    severity: list[str] | None = None
    tool: list[str] | None = None
    file: str | None = None      # substring match
    cwe: str | None = None       # exact, e.g. "CWE-89"; "none" = unclassified
    owasp: str | None = None     # prefix, e.g. "A03" or the full label
    q: str | None = None         # free text over title/description/rule/file
    min_confidence: str | None = None  # LOW | MEDIUM | HIGH: hide findings below this
    tag: str | None = None       # only findings carrying this context tag
    triage: str = "all"          # all | open (not triaged) | suppressed (has an active decision)
    extra: dict[str, Any] = field(default_factory=dict)


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _like(term: str) -> str:
    return "%" + _escape_like(term) + "%"


_CONFIDENCE_AT_LEAST = {"LOW": ["LOW", "MEDIUM", "HIGH"], "MEDIUM": ["MEDIUM", "HIGH"], "HIGH": ["HIGH"]}


def _apply_filters(stmt, scan_id: int, flt: FindingFilters | None):
    stmt = stmt.where(Finding.scan_id == scan_id)
    if not flt:
        return stmt
    if flt.severity:
        stmt = stmt.where(Finding.severity.in_([s.upper() for s in flt.severity]))
    if flt.tool:
        stmt = stmt.where(Finding.tool.in_([t.lower() for t in flt.tool]))
    if flt.file:
        stmt = stmt.where(Finding.file.ilike(_like(flt.file), escape="\\"))
    if flt.cwe:
        if flt.cwe.lower() == "none":
            stmt = stmt.where(Finding.cwe.is_(None))
        else:
            stmt = stmt.where(Finding.cwe == flt.cwe.upper())
    if flt.owasp:
        if flt.owasp.lower() == "none":
            stmt = stmt.where(Finding.owasp.is_(None))
        else:
            stmt = stmt.where(Finding.owasp.ilike(_escape_like(flt.owasp) + "%", escape="\\"))
    if flt.min_confidence:
        wanted = _CONFIDENCE_AT_LEAST.get(flt.min_confidence.upper())
        if wanted is not None:
            cond = Finding.confidence.in_(wanted)
            if flt.min_confidence.upper() != "HIGH":
                cond = or_(cond, Finding.confidence.is_(None))  # unknown confidence is not "low"
            stmt = stmt.where(cond)
    if flt.tag:
        # tags are a small controlled vocabulary stored as a JSON list; match the quoted token
        stmt = stmt.where(cast(Finding.tags, String).like('%"' + _escape_like(flt.tag.lower()) + '"%', escape="\\"))
    if flt.triage == "open":
        stmt = stmt.where(Finding.triage_decision_id.is_(None))
    elif flt.triage == "suppressed":
        stmt = stmt.where(Finding.triage_decision_id.is_not(None))
    if flt.q:
        pat = _like(flt.q)
        stmt = stmt.where(or_(
            Finding.title.ilike(pat, escape="\\"), Finding.description.ilike(pat, escape="\\"),
            Finding.rule_id.ilike(pat, escape="\\"), Finding.file.ilike(pat, escape="\\"),
        ))
    return stmt


def query_findings(
    db: Session,
    scan_id: int,
    flt: FindingFilters | None = None,
    *,
    sort_by: str = "severity",
    sort_dir: str = "desc",
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Finding], int]:
    limit = max(1, min(limit, MAX_PAGE_SIZE))
    column = SORT_COLUMNS.get(sort_by, Finding.severity_rank)  # whitelist, never raw input
    primary = column.asc() if sort_dir.lower() == "asc" else column.desc()
    total = db.scalar(_apply_filters(select(func.count(Finding.id)), scan_id, flt)) or 0
    stmt = _apply_filters(select(Finding), scan_id, flt).order_by(
        primary, Finding.severity_rank.desc(), Finding.file.asc(), Finding.line.asc(), Finding.id.asc()
    ).limit(limit).offset(max(0, offset))
    return list(db.scalars(stmt).all()), total


def get_finding(db: Session, scan_id: int, finding_id: int) -> Finding | None:
    return db.scalar(select(Finding).where(Finding.scan_id == scan_id, Finding.id == finding_id))


def all_findings(db: Session, scan_id: int) -> list[Finding]:
    """Every finding of a scan in a stable order (exports, comparison)."""
    return list(db.scalars(
        select(Finding).where(Finding.scan_id == scan_id)
        .order_by(Finding.severity_rank.desc(), Finding.file, Finding.line, Finding.id)
    ).all())


# ------------------------------------------------------------------ aggregates for charts
def aggregate_scan(db: Session, scan_id: int, *, top_files: int = 10, top_cwes: int = 15,
                   include_suppressed: bool = False) -> dict[str, Any]:
    """Chart data. Triaged (suppressed) findings are excluded unless ``include_suppressed``."""
    scope = [Finding.scan_id == scan_id] + ([] if include_suppressed else [Finding.triage_decision_id.is_(None)])
    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    for sev, n in db.execute(
        select(Finding.severity, func.count()).where(*scope).group_by(Finding.severity)
    ):
        if sev in sev_counts:
            sev_counts[sev] = n

    tool_counts = dict(db.execute(
        select(Finding.tool, func.count()).where(*scope).group_by(Finding.tool)
    ).all())

    def sev_sum(name: str):
        return func.sum(case((Finding.severity == name, 1), else_=0))

    file_rows = db.execute(
        select(Finding.file, func.count().label("n"), sev_sum("CRITICAL"), sev_sum("HIGH"),
               sev_sum("MEDIUM"), sev_sum("LOW"))
        .where(*scope).group_by(Finding.file)
        .order_by(func.count().desc(), Finding.file).limit(top_files)
    ).all()
    files = [{"file": f, "count": n, "critical": c or 0, "high": h or 0, "medium": m or 0, "low": l or 0}
             for f, n, c, h, m, l in file_rows]

    cwe_rows = db.execute(
        select(Finding.cwe, func.count()).where(*scope)
        .group_by(Finding.cwe).order_by(func.count().desc(), Finding.cwe).limit(top_cwes)
    ).all()
    owasp_rows = db.execute(
        select(Finding.owasp, func.count()).where(*scope)
        .group_by(Finding.owasp).order_by(Finding.owasp)
    ).all()

    return {
        "severity_counts": sev_counts,
        "tool_counts": tool_counts,
        "top_files": files,
        "cwe_breakdown": [{"cwe": c, "count": n} for c, n in cwe_rows],
        "owasp_breakdown": [{"owasp": o, "count": n} for o, n in owasp_rows],
    }


# ------------------------------------------------------------------ triage
def _active_decision(now):
    return and_(TriageDecision.revoked_at.is_(None), or_(TriageDecision.expires_at.is_(None), TriageDecision.expires_at > now))


def _has_active_decisions(db: Session, repo_id: int) -> bool:
    return bool(db.scalar(select(exists().where(TriageDecision.repository_id == repo_id, _active_decision(utcnow())))))


def finding_fingerprints(f: Finding) -> list[str]:
    """Every fingerprint a finding answers to (its own plus those of findings merged into it)."""
    return list(dict.fromkeys([f.fingerprint, *(f.merged_fingerprints or [])]))


def _active_by_fingerprint(db: Session, repo_id: int, now) -> dict[str, TriageDecision]:
    rows = db.scalars(
        select(TriageDecision).where(TriageDecision.repository_id == repo_id, _active_decision(now)).order_by(TriageDecision.id)
    ).all()
    return {r.fingerprint: r for r in rows}  # a newer decision overrides an older one


def recompute_scan_triage(db: Session, scan: Scan, now=None) -> None:
    """Re-resolve which findings are covered by an active decision, then refresh counts and scores.

    ``critical_count`` .. ``low_count`` and ``score`` describe the *open* findings; ``raw_score`` is the
    score as detected (nothing suppressed); ``total_findings`` is every stored finding.
    """
    with _triage_lock:
        now = now or utcnow()
        decisions = _active_by_fingerprint(db, scan.repository_id, now)
        rows = db.execute(
            select(Finding.id, Finding.fingerprint, Finding.merged_fingerprints, Finding.severity, Finding.confidence,
                   Finding.triage_decision_id).where(Finding.scan_id == scan.id)
        ).all()

        updates, open_pairs, all_pairs = [], [], []
        counts = {s: 0 for s in SEVERITY_ORDER}
        for fid, fp, merged, severity, confidence, current in rows:
            best = None
            for candidate in (fp, *(merged or [])):
                d = decisions.get(candidate)
                if d is not None and (best is None or d.id > best.id):
                    best = d
            new_id = best.id if best else None
            if new_id != current:
                updates.append({"id": fid, "triage_decision_id": new_id})
            all_pairs.append((severity, confidence))
            if new_id is None:
                open_pairs.append((severity, confidence))
                if severity in counts:
                    counts[severity] += 1
        if updates:
            db.execute(update(Finding), updates)
        db.execute(update(Scan).where(Scan.id == scan.id).values(
            critical_count=counts["CRITICAL"], high_count=counts["HIGH"], medium_count=counts["MEDIUM"], low_count=counts["LOW"],
            suppressed_count=len(rows) - len(open_pairs), score=compute_score(open_pairs, scan.total_lines),
            raw_score=compute_score(all_pairs, scan.total_lines), triage_computed_at=now,
        ))
        db.commit()
        db.refresh(scan)


def recompute_repository_scans(db: Session, repo_id: int) -> int:
    with _triage_lock:
        scans = db.scalars(select(Scan).where(Scan.repository_id == repo_id, Scan.status == ScanStatus.COMPLETED.value)).all()
        for scan in scans:
            recompute_scan_triage(db, scan)
        return len(scans)


def refresh_expired_triage(db: Session, scans: Sequence[Scan]) -> None:
    """Lazy expiry: if a decision expired since a scan's numbers were computed, recompute them now."""
    completed = [s for s in scans if s.status == ScanStatus.COMPLETED.value]
    if not completed:
        return
    now = utcnow()
    repo_ids = list({s.repository_id for s in completed})
    latest_expired = dict(db.execute(
        select(TriageDecision.repository_id, func.max(TriageDecision.expires_at))
        .where(
            TriageDecision.repository_id.in_(repo_ids),
            TriageDecision.revoked_at.is_(None),
            TriageDecision.expires_at.is_not(None),
            TriageDecision.expires_at <= now,
        )
        .group_by(TriageDecision.repository_id)
    ).all())
    if not latest_expired:
        return
    for scan in completed:
        exp = latest_expired.get(scan.repository_id)
        if exp is not None and (scan.triage_computed_at is None or exp > scan.triage_computed_at):
            recompute_scan_triage(db, scan, now)


def _matching_group_keys(db: Session, repo_id: int, fps: Sequence[str], now) -> list[str]:
    return list(db.scalars(
        select(TriageDecision.group_key).distinct().where(
            TriageDecision.repository_id == repo_id,
            TriageDecision.fingerprint.in_(fps),
            _active_decision(now),
        )
    ).all())


def set_triage(db: Session, scan: Scan, finding: Finding, *, status: str, reason: str, username: str, expires_at=None) -> None:
    """Record a decision for a finding (and every fingerprint merged into it), superseding earlier ones."""
    with _triage_lock:
        now = utcnow()
        fps = finding_fingerprints(finding)
        groups = _matching_group_keys(db, scan.repository_id, fps, now)
        match = or_(TriageDecision.fingerprint.in_(fps), TriageDecision.group_key.in_(groups)) if groups else TriageDecision.fingerprint.in_(fps)
        db.execute(update(TriageDecision).where(
            TriageDecision.repository_id == scan.repository_id, match, _active_decision(now),
        ).values(revoked_at=now, revoked_by=username))
        group = uuid.uuid4().hex
        for fp in fps:
            db.add(TriageDecision(
                repository_id=scan.repository_id, fingerprint=fp, status=status, reason=reason, group_key=group,
                rule_id=finding.rule_id, file=finding.file, title=finding.title or finding.rule_id, severity=finding.severity,
                created_by=username, created_at=now, expires_at=expires_at,
            ))
        db.commit()
        recompute_repository_scans(db, scan.repository_id)


def revoke_triage(db: Session, scan: Scan, finding: Finding, *, username: str) -> int:
    with _triage_lock:
        now = utcnow()
        fps = finding_fingerprints(finding)
        groups = _matching_group_keys(db, scan.repository_id, fps, now)
        match = or_(TriageDecision.fingerprint.in_(fps), TriageDecision.group_key.in_(groups)) if groups else TriageDecision.fingerprint.in_(fps)
        result = db.execute(update(TriageDecision).where(
            TriageDecision.repository_id == scan.repository_id, match, _active_decision(now),
        ).values(revoked_at=now, revoked_by=username))
        db.commit()
        if result.rowcount:
            recompute_repository_scans(db, scan.repository_id)
        return result.rowcount or 0


def decisions_for_ids(db: Session, ids: Sequence[int]) -> dict[int, TriageDecision]:
    if not ids:
        return {}
    return {d.id: d for d in db.scalars(select(TriageDecision).where(TriageDecision.id.in_(list(set(ids))))).all()}


def list_triage(db: Session, repo_id: int, *, include_inactive: bool = False, limit: int = 500) -> list[TriageDecision]:
    """One row per decision (merged findings share a group), newest first."""
    now = utcnow()
    stmt = select(TriageDecision).where(TriageDecision.repository_id == repo_id)
    if not include_inactive:
        stmt = stmt.where(_active_decision(now))
    seen, out = set(), []
    for d in db.scalars(stmt.order_by(TriageDecision.id.desc())).all():
        if d.group_key in seen:
            continue
        seen.add(d.group_key)
        out.append(d)
        if len(out) >= limit:
            break
    return out

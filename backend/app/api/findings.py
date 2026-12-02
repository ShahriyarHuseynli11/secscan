"""Finding list (filter / sort / paginate) and detail endpoints."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.schemas import FindingOut, FindingPage
from app.api.serialize import findings_out
from app.normalizer.context import KNOWN_TAGS
from app.db import crud
from app.db.session import get_db

router = APIRouter(prefix="/api/scans/{scan_id}/findings", tags=["findings"])


def _flatten(values: list[str] | None) -> list[str] | None:
    """Accept both ?severity=HIGH&severity=LOW and ?severity=HIGH,LOW."""
    if not values:
        return None
    out = [p.strip() for v in values for p in v.split(",") if p.strip()]
    return out or None


@router.get("", response_model=FindingPage, summary="List findings of a scan")
def list_findings(
    scan_id: int,
    severity: list[str] | None = Query(None, description="CRITICAL|HIGH|MEDIUM|LOW (repeatable or comma separated)"),
    tool: list[str] | None = Query(None, description="bandit|semgrep|secrets|osv"),
    file: str | None = Query(None, max_length=300, description="Substring of the file path"),
    cwe: str | None = Query(None, max_length=20, description="e.g. CWE-89, or 'none'"),
    owasp: str | None = Query(None, max_length=80, description="e.g. A03 or 'none'"),
    q: str | None = Query(None, max_length=200, description="Free-text search"),
    triage: Literal["all", "open", "suppressed"] = Query("all", description="open = not triaged; suppressed = false positive / accepted risk"),
    min_confidence: Literal["LOW", "MEDIUM", "HIGH"] | None = Query(
        None, description="Hide findings below this confidence (findings with unknown confidence count as MEDIUM)"),
    tag: str | None = Query(None, max_length=30, description="Only findings with this context tag: " + ", ".join(KNOWN_TAGS)),
    sort_by: Literal["severity", "tool", "file", "line", "cwe", "owasp", "rule"] = "severity",
    sort_dir: Literal["asc", "desc"] = "desc",
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> FindingPage:
    scan = crud.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    crud.refresh_expired_triage(db, [scan])
    sev, tools = _flatten(severity), _flatten(tool)
    allowed_sev, allowed_tools = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}, {"bandit", "semgrep", "secrets", "osv"}
    if sev and not {s.upper() for s in sev} <= allowed_sev:
        raise HTTPException(status_code=422, detail="severity must be one of CRITICAL, HIGH, MEDIUM, LOW.")
    if tools and not {t.lower() for t in tools} <= allowed_tools:
        raise HTTPException(status_code=422, detail="tool must be one of bandit, semgrep, secrets, osv.")

    if tag and tag.lower() not in KNOWN_TAGS:
        raise HTTPException(status_code=422, detail="tag must be one of " + ", ".join(KNOWN_TAGS) + ".")
    flt = crud.FindingFilters(severity=sev, tool=tools, file=file, cwe=cwe, owasp=owasp, q=q,
                              min_confidence=min_confidence.upper() if min_confidence else None,
                              tag=tag.lower() if tag else None, triage=triage)
    items, total = crud.query_findings(db, scan_id, flt, sort_by=sort_by, sort_dir=sort_dir,
                                       limit=limit, offset=offset)
    return FindingPage(items=findings_out(db, items), total=total, limit=limit, offset=offset)


@router.get("/{finding_id}", response_model=FindingOut, summary="Finding detail with code and fix advice")
def get_finding(scan_id: int, finding_id: int, db: Session = Depends(get_db)) -> FindingOut:
    scan = crud.get_scan(db, scan_id)
    finding = crud.get_finding(db, scan_id, finding_id) if scan else None
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    crud.refresh_expired_triage(db, [scan])
    db.refresh(finding)
    return findings_out(db, [finding])[0]

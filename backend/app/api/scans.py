"""Scan endpoints: create, poll, history, summary, comparison."""
from __future__ import annotations

import os

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.limiter import limiter, scan_limit
from app.api.serialize import findings_out
from app.api.schemas import (
    CompareOut, RepositoryOut, ScanCreate, ScanOut, ScanPage, ScanSummary, SeverityCounts,
    scan_to_out,
)
from app.auth.deps import Principal, require_role
from app.config import get_settings
from app.core.compare import compare_findings
from app.core.pipeline import run_scan, submit_scan
from app.core.pipeline import run_scan as _pipeline_run_scan
from app.core.policy import Policy
from app.core.url_validator import InvalidRepoURL, parse_github_url
from app.db import crud
from app.db.models import ScanStatus
from app.db.session import get_db

router = APIRouter(prefix="/api", tags=["scans"])
MAX_COMPARE_ITEMS = 500


def _get_scan_or_404(db: Session, scan_id: int):
    scan = crud.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.post(
    "/scans", response_model=ScanOut, status_code=202,
    summary="Start a scan of a public GitHub repository",
    responses={400: {"description": "Not a valid public GitHub repository URL"},
               429: {"description": "Rate limit exceeded"}, 503: {"description": "Scan queue is full"}},
)
@limiter.limit(scan_limit)
def create_scan(request: Request, body: ScanCreate, background_tasks: BackgroundTasks,
                db: Session = Depends(get_db), _: Principal = Depends(require_role("analyst"))) -> ScanOut:
    """Validates the URL, queues a background scan and returns immediately.

    Poll ``GET /api/scans/{id}`` until ``status`` is ``completed`` or ``failed``. If the same
    repository is already being scanned, that scan is returned instead of starting another.
    """
    try:
        parsed = parse_github_url(body.url)
    except InvalidRepoURL as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None

    app_settings = request.app.state.settings
    max_queued = (
        get_settings().max_queued_scans
        if "SECSCAN_MAX_QUEUED_SCANS" in os.environ
        else app_settings.max_queued_scans
    )
    try:
        scan, created = crud.queue_scan(db, parsed, max_queued=max_queued)
    except crud.QueueFullError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None

    if created:
        if run_scan is _pipeline_run_scan:
            submit_scan(scan.id, parsed, app_settings)
        else:
            background_tasks.add_task(run_scan, scan.id, parsed)
    return scan_to_out(crud.get_scan(db, scan.id))


@router.get("/scans", response_model=ScanPage, summary="Scan history")
def list_scans(
    repo: str | None = Query(None, max_length=200, pattern=r"^[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+$",
                             description="Filter by 'owner/name'"),
    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> ScanPage:
    scans, total = crud.list_scans(db, repo_key=repo, limit=limit, offset=offset)
    crud.refresh_expired_triage(db, scans)
    return ScanPage(items=[scan_to_out(s) for s in scans], total=total, limit=limit, offset=offset)


@router.get("/policy", summary="Active server-side scan policy")
def get_policy(request: Request) -> dict:
    """Allow / deny lists and thresholds the operator configured. Read-only: change it via server settings."""
    return Policy.from_settings(request.app.state.settings).snapshot()


@router.get("/repositories", response_model=list[RepositoryOut], summary="Scanned repositories")
def list_repositories(db: Session = Depends(get_db)):
    return crud.list_repositories(db)


@router.get("/scans/{scan_id}", response_model=ScanOut, summary="Scan status and metadata")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanOut:
    scan = _get_scan_or_404(db, scan_id)
    crud.refresh_expired_triage(db, [scan])
    return scan_to_out(scan)


@router.get("/scans/{scan_id}/summary", response_model=ScanSummary,
            summary="Aggregates for the dashboard charts")
def get_summary(scan_id: int, include_suppressed: bool = Query(False, description="Also count triaged findings"),
                db: Session = Depends(get_db)) -> ScanSummary:
    scan = _get_scan_or_404(db, scan_id)
    crud.refresh_expired_triage(db, [scan])
    return ScanSummary(scan=scan_to_out(scan), **crud.aggregate_scan(db, scan_id, include_suppressed=include_suppressed))


@router.get("/compare", response_model=CompareOut, summary="Compare two scans of the same repository")
def compare(base: int = Query(..., description="Older scan id"), target: int = Query(..., description="Newer scan id"),
            db: Session = Depends(get_db)) -> CompareOut:
    if base == target:
        raise HTTPException(status_code=400, detail="Choose two different scans to compare.")
    a, b = _get_scan_or_404(db, base), _get_scan_or_404(db, target)
    if a.repository_id != b.repository_id:
        raise HTTPException(status_code=400, detail="Both scans must belong to the same repository.")
    if a.status != ScanStatus.COMPLETED.value or b.status != ScanStatus.COMPLETED.value:
        raise HTTPException(status_code=409, detail="Both scans must be completed.")

    crud.refresh_expired_triage(db, [a, b])
    result = compare_findings(crud.all_findings(db, a.id), crud.all_findings(db, b.id))
    new_s, fixed_s, unchanged_s = result.new[:MAX_COMPARE_ITEMS], result.fixed[:MAX_COMPARE_ITEMS], result.unchanged[:MAX_COMPARE_ITEMS]
    serialized = findings_out(db, [*new_s, *fixed_s, *unchanged_s])
    n1, n2 = len(new_s), len(new_s) + len(fixed_s)
    return CompareOut(
        base=scan_to_out(a), target=scan_to_out(b),
        score_delta=(b.score - a.score) if (a.score is not None and b.score is not None) else None,
        counts_delta=SeverityCounts(
            critical=b.critical_count - a.critical_count, high=b.high_count - a.high_count,
            medium=b.medium_count - a.medium_count, low=b.low_count - a.low_count),
        new_count=len(result.new), fixed_count=len(result.fixed), unchanged_count=len(result.unchanged),
        new=serialized[:n1], fixed=serialized[n1:n2], unchanged=serialized[n2:],
        truncated=max(len(result.new), len(result.fixed), len(result.unchanged)) > MAX_COMPARE_ITEMS,
    )

"""Triage: record that a finding is a false positive or an accepted risk (analysts only, auth required)."""
from __future__ import annotations

from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.schemas import FindingOut, TriageOut
from app.api.serialize import findings_out
from app.auth.deps import Principal, require_authenticated
from app.db import crud
from app.db.models import TriageStatus, utcnow
from app.db.session import get_db

router = APIRouter(prefix="/api", tags=["triage"])

MIN_REASON = 10


class TriageIn(BaseModel):
    status: Literal["false_positive", "accepted_risk"]
    reason: str = Field(..., max_length=1000, description=f"Why (at least {MIN_REASON} characters). Shown to everyone who sees the finding.")
    expires_in_days: int | None = Field(
        None, ge=1, le=365,
        description="Reopen the finding after this many days. Accepted risks default to the server's triage_default_expiry_days.",
    )


def _load(db: Session, scan_id: int, finding_id: int):
    scan = crud.get_scan(db, scan_id)
    finding = crud.get_finding(db, scan_id, finding_id) if scan else None
    if scan is None or finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return scan, finding


@router.post(
    "/scans/{scan_id}/findings/{finding_id}/triage", response_model=FindingOut,
    summary="Mark a finding as a false positive or an accepted risk",
    responses={403: {"description": "Needs the analyst role and authentication enabled"}},
)
def triage_finding(scan_id: int, finding_id: int, body: TriageIn, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_authenticated("analyst"))) -> FindingOut:
    """The decision is stored server-side per repository and applies to this finding in **every** scan of the
    repository (past and future), and is excluded from the open counts and the score. It is keyed by the finding's
    fingerprint, which ignores line numbers, so it survives unrelated edits."""
    reason = body.reason.strip()
    if len(reason) < MIN_REASON:
        raise HTTPException(status_code=422, detail=f"Give a reason of at least {MIN_REASON} characters.")
    days = body.expires_in_days
    if days is None and body.status == TriageStatus.ACCEPTED_RISK.value:
        days = request.app.state.settings.triage_default_expiry_days
    scan, finding = _load(db, scan_id, finding_id)
    crud.set_triage(db, scan, finding, status=body.status, reason=reason, username=principal.username,
                    expires_at=utcnow() + timedelta(days=days) if days else None)
    return findings_out(db, [crud.get_finding(db, scan_id, finding_id)])[0]


@router.delete("/scans/{scan_id}/findings/{finding_id}/triage", response_model=FindingOut,
               summary="Reopen a triaged finding (the decision stays in the audit trail)")
def revoke(scan_id: int, finding_id: int, db: Session = Depends(get_db),
           principal: Principal = Depends(require_authenticated("analyst"))) -> FindingOut:
    scan, finding = _load(db, scan_id, finding_id)
    if not crud.revoke_triage(db, scan, finding, username=principal.username):
        raise HTTPException(status_code=404, detail="This finding has no active triage decision.")
    return findings_out(db, [crud.get_finding(db, scan_id, finding_id)])[0]


@router.get("/triage", response_model=list[TriageOut], summary="Triage decisions of a repository")
def list_decisions(
    repo: str = Query(..., max_length=200, pattern=r"^[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+$", description="owner/name"),
    include_inactive: bool = Query(False, description="Also show revoked and expired decisions (audit trail)"),
    db: Session = Depends(get_db),
) -> list[TriageOut]:
    repository = crud.get_repository_by_key(db, repo)
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found.")
    now = utcnow()
    return [
        TriageOut.model_validate(d).model_copy(update={
            "active": d.revoked_at is None and (d.expires_at is None or d.expires_at > now)})
        for d in crud.list_triage(db, repository.id, include_inactive=include_inactive)
    ]

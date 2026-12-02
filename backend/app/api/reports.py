"""Report export endpoints: JSON, CSV, PDF."""
from __future__ import annotations

import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.limiter import export_limit, limiter
from app.api.schemas import scan_to_out
from app.api.serialize import findings_out
from app.db import crud
from app.db.models import ScanStatus
from app.db.session import get_db
from app.reports.csv_export import build_csv
from app.reports.json_export import build_json
from app.reports.pdf_export import build_pdf

router = APIRouter(prefix="/api/scans", tags=["reports"])

MEDIA_TYPES = {"json": "application/json", "csv": "text/csv; charset=utf-8", "pdf": "application/pdf"}


def _safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)[:80]


@router.get("/{scan_id}/report.{fmt}", summary="Download a report (json, csv or pdf)",
            response_class=Response, responses={200: {"content": {m: {} for m in MEDIA_TYPES.values()}}})
@limiter.limit(export_limit)
def export_report(request: Request, scan_id: int, fmt: Literal["json", "csv", "pdf"],
                  db: Session = Depends(get_db)) -> Response:
    scan = crud.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan.status != ScanStatus.COMPLETED.value:
        raise HTTPException(status_code=409, detail="The scan has not completed yet.")

    crud.refresh_expired_triage(db, [scan])
    scan_out = scan_to_out(scan)
    findings = findings_out(db, crud.all_findings(db, scan_id))   # all of them, each with its triage decision
    if fmt == "csv":
        body = build_csv(findings)
    else:
        summary = crud.aggregate_scan(db, scan_id)                   # open findings only, like the dashboard
        if fmt == "json":
            body = build_json(scan_out, summary, findings)
        else:  # the PDF lists open findings and says how many triaged ones it leaves out
            open_findings = [f for f in findings if f.triage is None]
            body = build_pdf(scan_out, summary, open_findings, suppressed=len(findings) - len(open_findings))

    filename = f"secscan-{_safe_name(scan.repository.full_name.replace('/', '-'))}-scan{scan.id}.{fmt}"
    return Response(content=body, media_type=MEDIA_TYPES[fmt], headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
    })

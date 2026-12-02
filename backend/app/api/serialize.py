"""Turn ORM findings into API objects, attaching triage decision details in one batched query."""
from __future__ import annotations

from typing import Sequence

from sqlalchemy.orm import Session

from app.api.schemas import FindingOut, TriageInfo
from app.db import crud
from app.db.models import Finding


def findings_out(db: Session, findings: Sequence[Finding]) -> list[FindingOut]:
    decisions = crud.decisions_for_ids(db, [f.triage_decision_id for f in findings if f.triage_decision_id])
    out: list[FindingOut] = []
    for f in findings:
        item = FindingOut.model_validate(f)
        d = decisions.get(f.triage_decision_id) if f.triage_decision_id else None
        if d is not None:
            item.triage = TriageInfo.model_validate(d)
        out.append(item)
    return out

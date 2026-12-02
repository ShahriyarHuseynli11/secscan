"""JSON report."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Sequence

from app.api.schemas import FindingOut, ScanOut


def build_json(scan: ScanOut, summary: dict[str, Any], findings: Sequence[FindingOut]) -> bytes:
    doc = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "format_version": 1,
        "scan": scan.model_dump(mode="json"),
        "summary": summary,
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8")

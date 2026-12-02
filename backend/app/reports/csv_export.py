"""CSV report with spreadsheet formula-injection protection.

Finding text comes from scanned (untrusted) repositories. A cell that starts with ``=``,
``+``, ``-`` or ``@`` is executed as a formula by Excel/LibreOffice, so such cells are
prefixed with an apostrophe (OWASP CSV-injection guidance).
"""
from __future__ import annotations

import csv
import io
from typing import Sequence

from app.api.schemas import FindingOut

COLUMNS = ["id", "severity", "tool", "rule_id", "cwe", "owasp", "file", "line", "end_line",
           "title", "description", "remediation", "confidence", "tags", "triage_status", "triage_reason", "triage_by", "code_snippet"]
_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def csv_safe(value: object) -> object:
    if isinstance(value, str) and (value.startswith(_DANGEROUS_PREFIXES) or value.lstrip(" ").startswith(_DANGEROUS_PREFIXES)):
        return "'" + value
    return value


def build_csv(findings: Sequence[FindingOut]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for f in findings:
        row = f.model_dump()
        row["tags"] = ";".join(f.tags)
        t = f.triage
        row["triage_status"], row["triage_reason"], row["triage_by"] = (t.status, t.reason, t.created_by) if t else ("", "", "")
        writer.writerow([csv_safe("" if row[c] is None else row[c]) for c in COLUMNS])
    return ("\ufeff" + buf.getvalue()).encode("utf-8")  # BOM so Excel detects UTF-8

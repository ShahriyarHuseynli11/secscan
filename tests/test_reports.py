import csv
import io
import json

import pytest

from app.api.schemas import FindingOut, scan_to_out
from app.db import crud
from app.db.models import Finding
from app.db.session import get_sessionmaker, session_scope
from app.reports.csv_export import COLUMNS, build_csv, csv_safe
from app.reports.pdf_export import MAX_FINDINGS, build_pdf, esc, pdf_safe
from tests.test_api import start


def report(client, sid, fmt):
    return client.get(f"/api/scans/{sid}/report.{fmt}")


# ------------------------------------------------------------------ JSON
def test_json_report(client):
    sid = start(client)["id"]
    r = report(client, sid, "json")
    assert r.status_code == 200 and r.headers["content-type"] == "application/json"
    assert r.headers["content-disposition"] == f'attachment; filename="secscan-OWASP-NodeGoat-scan{sid}.json"'
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    doc = r.json()
    assert doc["format_version"] == 1 and doc["generated_at"]
    assert doc["scan"]["repository"]["full_name"] == "OWASP/NodeGoat" and doc["scan"]["id"] == sid
    assert len(doc["findings"]) == 16 == doc["scan"]["total_findings"]
    f = doc["findings"][0]
    assert {"id", "tool", "rule_id", "severity", "cwe", "owasp", "file", "line", "code_snippet",
            "description", "remediation"} <= set(f)
    assert sum(doc["summary"]["severity_counts"].values()) == 16
    assert "Sup3rS3cretPassw0rd!" not in r.text                       # no plaintext credentials in exports


# ------------------------------------------------------------------ CSV
def test_csv_report(client):
    sid = start(client)["id"]
    r = report(client, sid, "csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.content.startswith(b"\xef\xbb\xbf")                      # UTF-8 BOM for Excel
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0] == COLUMNS and len(rows) == 17
    sev_i, file_i = COLUMNS.index("severity"), COLUMNS.index("file")
    assert rows[1][sev_i] == "CRITICAL" and not rows[1][file_i].startswith("/")
    assert "Sup3rS3cretPassw0rd!" not in r.text


@pytest.mark.parametrize("value,safe", [
    ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"), ("+1+1", "'+1+1"), ("-2+3", "'-2+3"),
    ("@SUM(A1)", "'@SUM(A1)"), ("\tTAB", "'\tTAB"), ("normal text", "normal text"), (42, 42), ("", ""),
])
def test_csv_safe(value, safe):
    assert csv_safe(value) == safe


def test_csv_neutralises_formulas_from_scanned_repos(client):
    sid = start(client)["id"]
    with session_scope() as db:
        f = db.query(Finding).filter(Finding.scan_id == sid).first()
        f.title = '=HYPERLINK("http://evil.example","click")'
        f.description = "+cmd|' /C calc'!A0"
        f.code_snippet = "@SUM(1+1)\n=1+1"
        f.remediation = "-2+3"
    rows = list(csv.DictReader(io.StringIO(report(client, sid, "csv").content.decode("utf-8-sig"))))
    hit = next(r for r in rows if r["title"].startswith("'="))
    assert hit["description"].startswith("'+") and hit["code_snippet"].startswith("'@")
    assert hit["remediation"].startswith("'-")
    assert not any(c.startswith(("=", "+", "@")) for r in rows for c in r.values())


# ------------------------------------------------------------------ PDF
def test_pdf_report(client):
    sid = start(client)["id"]
    r = report(client, sid, "pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF-") and r.content.rstrip().endswith(b"%%EOF")
    assert len(r.content) > 5_000
    assert r.headers["content-disposition"].endswith(f'scan{sid}.pdf"')


def test_pdf_handles_hostile_text_without_crashing(client):
    sid = start(client)["id"]
    nasty = [
        "</para><font color=red>boom", "<b>unclosed <i>tags", "&lt;&amp;&#0;", "<img src=file:///etc/passwd>",
        "\x00\x01null bytes", "漢字 emoji 😀 العربية", "A" * 5000, "<a href='javascript:alert(1)'>x</a>",
        "<para><seq/><onDraw name=evil/>", "%(foo)s {bar} $(baz)",
    ]
    with session_scope() as db:
        for f, text in zip(db.query(Finding).filter(Finding.scan_id == sid).limit(len(nasty)), nasty):
            f.title, f.description, f.remediation, f.code_snippet, f.file = text, text, text, text, text[:200]
    r = report(client, sid, "pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF-")


def test_pdf_text_is_escaped_not_interpreted(monkeypatch, client):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    monkeypatch.setattr(rl_config, "useA85", 0)
    sid = start(client)["id"]
    with session_scope() as db:
        f = db.query(Finding).filter(Finding.scan_id == sid).first()
        f.description = "visible </para><font color=red>literal markup"
    raw = report(client, sid, "pdf").content
    assert b"literal markup" in raw and b"Security scan report" in raw
    # ReportLab emits "<", "/para", ">" ... as separate literal text operations: drawn, not parsed.
    assert b"(/para) Tj" in raw and b"(font color=red) Tj" in raw


def test_pdf_caps_findings_and_mentions_it(monkeypatch, client):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    monkeypatch.setattr(rl_config, "useA85", 0)
    sid = start(client)["id"]
    with get_sessionmaker()() as db:
        scan = scan_to_out(crud.get_scan(db, sid))
        base = FindingOut.model_validate(crud.all_findings(db, sid)[0])
    many = [base.model_copy(update={"id": i, "title": f"Finding number {i}"}) for i in range(MAX_FINDINGS + 25)]
    pdf = build_pdf(scan, {}, many)
    assert pdf.startswith(b"%PDF-")
    assert f"most severe of {MAX_FINDINGS + 25} findings".encode() in pdf
    assert b"Finding number 10" in pdf and b"Finding number 340" not in pdf


def test_pdf_empty_scan(client):
    sid = start(client)["id"]
    with get_sessionmaker()() as db:
        scan = scan_to_out(crud.get_scan(db, sid))
    assert build_pdf(scan, {}, []).startswith(b"%PDF-")


def test_pdf_helpers():
    assert pdf_safe("a\tb\x00c") == "a    b c"
    assert pdf_safe("日本") == "??"
    assert pdf_safe("x" * 50, 10) == "x" * 9 + "..."
    assert esc("<b>&") == "&lt;b&gt;&amp;"
    assert pdf_safe(None) == ""


# ------------------------------------------------------------------ endpoint behaviour
def test_report_errors(client, idle_client):
    assert report(client, 999, "json").status_code == 404
    sid = start(client)["id"]
    assert report(client, sid, "xml").status_code == 422
    assert report(client, sid, "docx").status_code == 422
    queued = start(idle_client)                       # never ran -> still queued
    assert report(idle_client, queued["id"], "pdf").status_code == 409


def test_export_rate_limit(monkeypatch, client):
    from app.api.limiter import limiter
    from app.config import get_settings
    sid = start(client)["id"]
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_EXPORT", "2/minute")
    get_settings.cache_clear()
    limiter.reset()
    codes = [report(client, sid, "json").status_code for _ in range(4)]
    assert codes == [200, 200, 429, 429]


# ------------------------------------------------------------------ confidence and tags in exports
def test_csv_has_confidence_and_tags_columns(client):
    sid = start(client)["id"]
    rows = list(csv.DictReader(io.StringIO(report(client, sid, "csv").content.decode("utf-8-sig"))))
    assert "tags" in rows[0] and "confidence" in COLUMNS
    imp = next(r for r in rows if r["rule_id"] == "B404")
    assert imp["tags"] == "import-only" and imp["confidence"] == "LOW"
    assert next(r for r in rows if r["rule_id"] == "B602")["tags"] == "corroborated"


def test_json_report_includes_tags(client):
    sid = start(client)["id"]
    findings = report(client, sid, "json").json()["findings"]
    assert next(f for f in findings if f["rule_id"] == "B404")["tags"] == ["import-only"]


def test_pdf_shows_confidence_and_tags(monkeypatch, client):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    monkeypatch.setattr(rl_config, "useA85", 0)
    sid = start(client)["id"]
    raw = report(client, sid, "pdf").content
    assert b"LOW confidence" in raw and b"import-only" in raw

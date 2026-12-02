"""PDF report (reportlab, pure Python).

All text originates from scanned repositories and must be treated as untrusted: reportlab
``Paragraph`` parses an XML-like mini-language, so everything is XML-escaped first, and
characters outside Latin-1 (not renderable by the built-in fonts) are replaced.
"""
from __future__ import annotations

import io
from typing import Any, Sequence
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from app.api.schemas import FindingOut, ScanOut

MAX_FINDINGS = 300
MAX_SNIPPET_LINES = 12
MAX_LINE_CHARS = 95

SEV_COLORS = {
    "CRITICAL": colors.HexColor("#b91c1c"), "HIGH": colors.HexColor("#ea580c"),
    "MEDIUM": colors.HexColor("#ca8a04"), "LOW": colors.HexColor("#2563eb"),
}
INK = colors.HexColor("#1f2937")
MUTED = colors.HexColor("#6b7280")
RULE = colors.HexColor("#d1d5db")


def pdf_safe(value: object, limit: int | None = None) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\t", "    ")
    text = "".join(ch if (ch == "\n" or ord(ch) >= 32) else " " for ch in text)
    text = text.encode("latin-1", "replace").decode("latin-1")
    if limit and len(text) > limit:
        text = text[: limit - 1] + "..."
    return text


def esc(value: object, limit: int | None = None) -> str:
    return escape(pdf_safe(value, limit))


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=9,
                          leading=12, textColor=INK)
    return {
        "title": ParagraphStyle("title", parent=body, fontName="Helvetica-Bold", fontSize=20, leading=24),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=13, leading=16,
                             spaceBefore=14, spaceAfter=6),
        "body": body,
        "small": ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=MUTED),
        "finding": ParagraphStyle("finding", parent=body, fontName="Helvetica-Bold", fontSize=10, leading=13),
        "cell": ParagraphStyle("cell", parent=body, fontSize=8.5, leading=10.5),
        "code": ParagraphStyle("code", parent=body, fontName="Courier", fontSize=7.5, leading=9,
                               backColor=colors.HexColor("#f3f4f6"), borderPadding=4),
    }


def _table(rows: list[list[Any]], widths: list[float], header: bool = True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"), ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f4f6")),
                  ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    t.setStyle(TableStyle(style))
    return t


def _snippet(finding: FindingOut, st: dict[str, ParagraphStyle]) -> Preformatted | None:
    if not finding.code_snippet.strip():
        return None
    start = finding.snippet_start_line
    out = []
    for i, raw in enumerate(finding.code_snippet.splitlines()[:MAX_SNIPPET_LINES]):
        prefix = f"{start + i:>5}  " if start else ""
        out.append(prefix + pdf_safe(raw, MAX_LINE_CHARS))
    return Preformatted("\n".join(out), st["code"])


def _finding_block(f: FindingOut, st: dict[str, ParagraphStyle]) -> KeepTogether:
    color = SEV_COLORS.get(f.severity, INK).hexval()[2:]
    loc = f"{esc(f.file)}" + (f":{f.line}" if f.line else "")
    extra = ""
    if f.confidence:
        extra = f"{esc(f.confidence)} confidence" + (f" ({esc(', '.join(f.tags))})" if f.tags else "")
    meta = " | ".join(x for x in [loc, esc(f.tool), esc(f.rule_id, 80), esc(f.cwe or ""), esc(f.owasp or ""), extra] if x)
    parts: list[Any] = [
        Paragraph(f'<font color="#{color}">[{esc(f.severity)}]</font> {esc(f.title or f.rule_id, 160)}', st["finding"]),
        Paragraph(meta, st["small"]),
        Spacer(1, 2),
        Paragraph(esc(f.description, 700).replace("\n", "<br/>"), st["body"]),
    ]
    if f.remediation:
        parts.append(Paragraph(f"<b>Fix:</b> {esc(f.remediation, 600)}".replace("\n", "<br/>"), st["body"]))
    snip = _snippet(f, st)
    if snip is not None:
        parts += [Spacer(1, 3), snip]
    parts.append(Spacer(1, 10))
    return KeepTogether(parts)


def build_pdf(scan: ScanOut, summary: dict[str, Any], findings: Sequence[FindingOut], suppressed: int = 0) -> bytes:
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title=pdf_safe(f"Security report - {scan.repository.full_name}"), author="SecScan",
    )
    width = A4[0] - 36 * mm
    story: list[Any] = []

    story += [Paragraph("Security scan report", st["title"]),
              Paragraph(esc(scan.repository.full_name), st["h2"]),
              Paragraph(esc(scan.repository.url), st["small"])]
    when = scan.finished_at or scan.created_at
    meta_rows = [
        ["Scan", f"#{scan.id}", "Date", when.strftime("%Y-%m-%d %H:%M UTC")],
        ["Branch", Paragraph(esc(scan.branch or "-", 120), st["cell"]), "Commit", pdf_safe((scan.commit_sha or "-")[:12])],
        ["Files scanned", f"{scan.files_scanned:,}", "Lines of code", f"{scan.total_lines:,}"],
    ]
    story += [Spacer(1, 6), _table(meta_rows, [28 * mm, 52 * mm, 28 * mm, width - 108 * mm], header=False)]

    story.append(Paragraph("Security score", st["h2"]))
    score_txt = "n/a" if scan.score is None else f"{scan.score}/100 (grade {scan.grade})"
    story.append(Paragraph(f'<font size="18"><b>{esc(score_txt)}</b></font>', st["body"]))
    if scan.raw_score is not None and scan.score is not None and scan.raw_score != scan.score:
        story.append(Paragraph(f"Before triage: {scan.raw_score}/100. Findings marked false positive or accepted risk are excluded.", st["small"]))

    c = scan.counts
    open_total = c.critical + c.high + c.medium + c.low
    if suppressed:
        sev_rows = [["Critical", "High", "Medium", "Low", "Open", "Triaged"],
                    [str(c.critical), str(c.high), str(c.medium), str(c.low), str(open_total), str(suppressed)]]
        sev_table = _table(sev_rows, [width / 6] * 6)
    else:
        sev_rows = [["Critical", "High", "Medium", "Low", "Total"],
                    [str(c.critical), str(c.high), str(c.medium), str(c.low), str(open_total)]]
        sev_table = _table(sev_rows, [width / 5] * 5)
    sev_table.setStyle(TableStyle([
        ("TEXTCOLOR", (0, 0), (0, 0), SEV_COLORS["CRITICAL"]), ("TEXTCOLOR", (1, 0), (1, 0), SEV_COLORS["HIGH"]),
        ("TEXTCOLOR", (2, 0), (2, 0), SEV_COLORS["MEDIUM"]), ("TEXTCOLOR", (3, 0), (3, 0), SEV_COLORS["LOW"]),
        ("FONTSIZE", (0, 1), (-1, 1), 14), ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
    ]))
    story += [Spacer(1, 6), sev_table]

    if scan.analyzers:
        story.append(Paragraph("Analyzers", st["h2"]))
        rows = [["Tool", "Status", "Findings", "Note"]]
        for a in scan.analyzers:
            rows.append([pdf_safe(a.tool), pdf_safe(a.status), str(a.findings), Paragraph(esc(a.message or "", 160), st["cell"])])
        story.append(_table(rows, [28 * mm, 22 * mm, 20 * mm, width - 70 * mm]))

    top_files = summary.get("top_files") or []
    if top_files:
        story.append(Paragraph("Most affected files", st["h2"]))
        rows = [["File", "Findings"]] + [[Paragraph(esc(f["file"], 120), st["cell"]), str(f["count"])] for f in top_files]
        story.append(_table(rows, [width - 25 * mm, 25 * mm]))

    owasp = [o for o in (summary.get("owasp_breakdown") or []) if o.get("owasp")]
    if owasp:
        story.append(Paragraph("OWASP Top 10 (2021) breakdown", st["h2"]))
        rows = [["Category", "Findings"]] + [[Paragraph(esc(o["owasp"], 120), st["cell"]), str(o["count"])] for o in owasp]
        story.append(_table(rows, [width - 25 * mm, 25 * mm]))

    story.append(Paragraph("Findings", st["h2"]))
    if suppressed:
        story.append(Paragraph(
            f"{suppressed} finding(s) marked false positive or accepted risk are not listed here. "
            "Export JSON or CSV to see them with the reason and who decided.", st["small"]))
    shown = list(findings)[:MAX_FINDINGS]
    if not shown:
        story.append(Paragraph("No findings were reported.", st["body"]))
    for f in shown:
        story.append(_finding_block(f, st))
    if len(findings) > MAX_FINDINGS:
        story.append(Paragraph(
            f"Showing the {MAX_FINDINGS} most severe of {len(findings)} findings. "
            "Export JSON or CSV for the complete list.", st["small"]))

    def footer(canvas, doc_):  # noqa: ANN001
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 9 * mm, pdf_safe(f"SecScan - {scan.repository.full_name} - scan #{scan.id}"))
        canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()

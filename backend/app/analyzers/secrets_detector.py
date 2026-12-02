"""Custom secrets detector: provider-specific regexes + keyword/entropy heuristics.

Detection patterns live in ``app.core.secret_patterns`` (shared with snippet redaction).
Found secrets are **redacted** before they are stored or shown; only a short prefix is kept.
"""
from __future__ import annotations

from pathlib import Path

from app.analyzers.base import AnalysisContext, Analyzer, AnalyzerOutput
from app.core.language_detect import is_scannable_text, iter_repo_files
from app.core.secret_patterns import (  # noqa: F401 - names re-exported for callers/tests
    DOC_EXTENSIONS, MAX_LINE_LENGTH, PROVIDER_RULES, SecretHit, is_placeholder, redact, redact_pem_line,
    redact_text, scan_line, shannon_entropy,
)
from app.normalizer.cwe_owasp_map import resolve_owasp
from app.normalizer.remediation import remediation_for
from app.normalizer.schema import NormalizedFinding, Tool, compute_fingerprint

MAX_FINDINGS_PER_FILE = 50
MAX_FINDINGS_TOTAL = 2000

CWE = "CWE-798"
ROTATE_NOTE = (
    "\n\nTreat this credential as compromised: rotate/revoke it now. Deleting it from the "
    "latest commit is not enough because it remains in git history."
)


def _redact_line(line: str, secret: str, suffix: str = "", *, reveal: bool = False) -> str:
    text = redact_pem_line(line) if reveal else (line.replace(secret, redact(secret)) if secret else line)
    # Redact any sibling secrets on the same line so one finding's snippet never leaks another secret.
    text = redact_text(text, suffix, include_entropy=True)
    return text.strip()[:300]


def scan_text(text: str, rel_file: str, suffix: str = "") -> list[NormalizedFinding]:
    """Scan one file's text and return findings (secrets already redacted)."""
    findings: list[NormalizedFinding] = []
    is_doc = suffix in DOC_EXTENSIONS
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) < 8 or len(line) > MAX_LINE_LENGTH:
            continue
        for hit in scan_line(line, suffix, is_doc):
            redacted = _redact_line(line, hit.secret, suffix, reveal=hit.reveal)
            if hit.reveal:  # a PEM header is a public marker; the key material is never on this line
                description = (f"A {hit.title.lower()} header is committed in source control. "
                               "The key material itself is not stored in this report.")
            else:
                description = (f"A {hit.title.lower()} appears to be committed in source code "
                               f"(value redacted: {redact(hit.secret)}).")
            owasp = resolve_owasp(CWE)
            findings.append(
                NormalizedFinding(
                    tool=Tool.SECRETS,
                    rule_id=hit.rule_id,
                    severity=hit.severity,
                    title=hit.title,
                    description=description,
                    cwe=CWE,
                    owasp=owasp,
                    file=rel_file,
                    line=lineno,
                    end_line=lineno,
                    code_snippet=redacted,
                    snippet_start_line=lineno,
                    remediation=remediation_for(cwe=CWE, owasp=owasp) + ROTATE_NOTE,
                    confidence=hit.confidence,
                    references=["https://cwe.mitre.org/data/definitions/798.html"],
                    fingerprint=compute_fingerprint("secrets", hit.rule_id, rel_file, redacted),
                )
            )
            if len(findings) >= MAX_FINDINGS_PER_FILE:
                return findings
    return findings


def _read_text(path: Path, max_bytes: int) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:1024]:
        return None  # binary
    return data.decode("utf-8", errors="ignore")


class SecretsAnalyzer(Analyzer):
    name = "secrets"

    def analyze(self, ctx: AnalysisContext) -> AnalyzerOutput:
        findings: list[NormalizedFinding] = []
        skipped_large = 0
        for path in iter_repo_files(ctx.root, max_files=ctx.settings.max_files):
            if not is_scannable_text(path):
                continue
            text = _read_text(path, ctx.settings.max_file_bytes)
            if text is None:
                skipped_large += 1
                continue
            rel = path.relative_to(ctx.root).as_posix()
            suffix = ".env" if path.name.lower().startswith(".env") else path.suffix.lower()
            findings.extend(scan_text(text, rel, suffix))
            if len(findings) >= MAX_FINDINGS_TOTAL:
                findings = findings[:MAX_FINDINGS_TOTAL]
                return AnalyzerOutput(findings, f"Stopped after {MAX_FINDINGS_TOTAL} findings.")
        note = f"{skipped_large} large/binary file(s) skipped." if skipped_large else None
        return AnalyzerOutput(findings, note)

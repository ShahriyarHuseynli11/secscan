"""Convert raw tool output (already-decoded JSON) into ``NormalizedFinding`` objects.

These functions are pure (apart from reading source lines for snippets) so they can be
unit-tested against recorded tool output in ``tests/fixtures``.

Severity policy (documented in docs/scoring.md):
* Bandit    HIGH severity + HIGH confidence -> CRITICAL, otherwise HIGH / MEDIUM / LOW as reported.
* Semgrep   ERROR -> HIGH, WARNING -> MEDIUM, INFO -> LOW; ERROR rules whose metadata says
            impact HIGH *and* likelihood HIGH are promoted to CRITICAL.
* OSV       GitHub advisory severity if present, else computed from the CVSS v3 vector.
* Secrets   assigned per rule by the secrets detector.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from app.core.secret_patterns import redact_quoted_literals, redact_text
from app.normalizer.cwe_owasp_map import OWASP_2021, resolve_owasp
from app.normalizer.remediation import remediation_for
from app.normalizer.schema import NormalizedFinding, Severity, Tool, compute_fingerprint, normalize_cwe
from app.normalizer.snippets import read_snippet, relativize


# --------------------------------------------------------------------------- redaction
# Credentials must never be stored or exported in plaintext, whichever tool found them.
# Bandit's hard-coded-password rules even quote the literal in their message.
_BANDIT_PASSWORD_RULES = {"B105", "B106", "B107"}
# "import X" rules: they flag the import statement, not a dangerous call. B413 (pycrypto) is
# deliberately NOT here: that library is unmaintained and has known flaws, so the import matters.
BANDIT_IMPORT_ONLY_RULES = frozenset(
    {f"B{n}" for n in (401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 415)}
)


def _file_suffix(rel_file: str) -> str:
    name = Path(rel_file).name.lower()
    return ".env" if name.startswith(".env") else Path(rel_file).suffix.lower()


def scrub_snippet(text: str, *, start_line: int | None, flagged: tuple[int, int] | None,
                  mask_literals: bool = False, suffix: str = "") -> str:
    """Redact detected secrets; optionally mask every string literal on the flagged lines."""
    text = redact_text(text, suffix=suffix)
    if mask_literals and text and start_line and flagged:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            if flagged[0] <= start_line + i <= flagged[1]:
                lines[i] = redact_quoted_literals(line)
        text = "\n".join(lines)
    return text

# --------------------------------------------------------------------------- Bandit

_BANDIT_SEV = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_BANDIT_NUMBERED = re.compile(r"^(\d+)\s?(.*)$")


def bandit_severity(severity: str | None, confidence: str | None) -> Severity:
    sev = (severity or "").upper()
    if sev == "HIGH" and (confidence or "").upper() == "HIGH":
        return Severity.CRITICAL
    return _BANDIT_SEV.get(sev, Severity.LOW)


def _clean_bandit_code(code: str | None) -> tuple[str, int | None]:
    """Bandit prefixes each snippet line with its number ('12 foo()'); strip that."""
    if not code:
        return "", None
    out: list[str] = []
    first: int | None = None
    for raw in code.rstrip("\n").splitlines():
        m = _BANDIT_NUMBERED.match(raw)
        if m:
            first = int(m.group(1)) if first is None else first
            out.append(m.group(2))
        else:
            out.append(raw)
    return "\n".join(out), first


def _humanize(identifier: str) -> str:
    text = re.sub(r"[-_]+", " ", identifier).strip()
    return text[:1].upper() + text[1:] if text else identifier


def parse_bandit(data: dict[str, Any], root: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    file_cache: dict[str, list[str] | None] = {}
    for r in data.get("results", []) or []:
        file = relativize(r.get("filename", ""), root)
        suffix = _file_suffix(file)
        line = r.get("line_number")
        line_range = r.get("line_range") or ([line] if line else [])
        end = max(line_range) if line_range else line
        test_id = r.get("test_id", "B000")
        cwe = normalize_cwe((r.get("issue_cwe") or {}).get("id"))
        owasp = resolve_owasp(cwe)

        snip = read_snippet(root, file, line, end, cache=file_cache)
        fallback_text, fallback_start = _clean_bandit_code(r.get("code"))
        snippet_text = snip.text or fallback_text
        start_line = snip.start_line if snip.text else fallback_start
        matched = snip.matched or fallback_text
        matched_start = line if snip.matched else fallback_start

        mask = test_id in _BANDIT_PASSWORD_RULES
        flagged = (line, end) if line and end else None
        snippet_text = scrub_snippet(snippet_text, start_line=start_line, flagged=flagged, mask_literals=mask, suffix=suffix)
        matched = scrub_snippet(matched, start_line=matched_start, flagged=flagged, mask_literals=mask, suffix=suffix)
        message = str(r.get("issue_text") or "")
        message = redact_quoted_literals(message) if mask else redact_text(message, suffix=suffix)

        more = r.get("more_info")
        findings.append(
            NormalizedFinding(
                tool=Tool.BANDIT,
                rule_id=test_id,
                severity=bandit_severity(r.get("issue_severity"), r.get("issue_confidence")),
                title=_humanize(r.get("test_name", test_id)),
                description=message,
                cwe=cwe,
                owasp=owasp,
                file=file,
                line=line,
                end_line=end,
                code_snippet=snippet_text,
                snippet_start_line=start_line,
                remediation=remediation_for(rule_id=test_id, cwe=cwe, owasp=owasp),
                confidence=(r.get("issue_confidence") or "").upper() or None,
                tags=["import-only"] if test_id in BANDIT_IMPORT_ONLY_RULES else [],
                references=[more] if more else [],
                fingerprint=compute_fingerprint("bandit", test_id, file, matched),
            )
        )
    return findings


# --------------------------------------------------------------------------- Semgrep

MAX_TRACE_STEPS = 20


def _trace_node(node: Any, root: Path) -> tuple[str, int | None, str] | None:
    """Semgrep emits ``["CliLoc", [location, "code"]]`` (or a ``{location, content}`` dict)."""
    loc, content = None, ""
    if isinstance(node, dict):
        loc, content = node.get("location"), str(node.get("content", ""))
    elif isinstance(node, list) and len(node) == 2 and isinstance(node[1], list) and len(node[1]) == 2:
        loc, content = node[1][0], str(node[1][1])
    if not isinstance(loc, dict) or "path" not in loc:
        return None
    rel = relativize(str(loc["path"]), root)
    line = (loc.get("start") or {}).get("line")
    return rel, line if isinstance(line, int) else None, redact_text(content.strip(), suffix=_file_suffix(rel))[:200]


def _expand_trace_node(node: Any, root: Path, kind: str, depth: int = 0) -> list[dict]:
    """Expand ``CliLoc``, dict, or recursive ``CliCall`` nodes into flat trace steps."""
    if depth > 10 or node is None:
        return []
    if isinstance(node, list) and len(node) == 2 and node[0] == "CliCall" and isinstance(node[1], list) and len(node[1]) == 3:
        call_loc, inter_vars, nested = node[1]
        out: list[dict] = []
        if kind == "source":
            out.extend(_expand_trace_node(nested, root, "source", depth + 1))
            for iv in inter_vars or []:
                out.extend(_expand_trace_node(iv, root, "propagation", depth + 1))
            parsed = _trace_node(call_loc, root)
            if parsed:
                out.append({"kind": "propagation", "file": parsed[0], "line": parsed[1], "code": parsed[2]})
        else:
            parsed = _trace_node(call_loc, root)
            if parsed:
                out.append({"kind": "propagation", "file": parsed[0], "line": parsed[1], "code": parsed[2]})
            for iv in inter_vars or []:
                out.extend(_expand_trace_node(iv, root, "propagation", depth + 1))
            out.extend(_expand_trace_node(nested, root, kind, depth + 1))
        return out
    parsed = _trace_node(node, root)
    if parsed:
        return [{"kind": kind, "file": parsed[0], "line": parsed[1], "code": parsed[2]}]
    return []


def parse_dataflow_trace(trace: Any, root: Path) -> list[dict]:
    """Normalise Semgrep's ``dataflow_trace`` into ``[{kind, file, line, code}]`` (source -> sink)."""
    if not isinstance(trace, dict):
        return []
    sources = _expand_trace_node(trace.get("taint_source"), root, "source")
    props: list[dict] = []
    for node in trace.get("intermediate_vars") or []:
        props.extend(_expand_trace_node(node, root, "propagation"))
    sinks = _expand_trace_node(trace.get("taint_sink"), root, "sink")
    if not any(s["kind"] == "source" for s in sources) or not any(s["kind"] == "sink" for s in sinks):
        return []  # a trace needs both ends
    first_source = next(s for s in sources if s["kind"] == "source")
    last_sink = next(s for s in reversed(sinks) if s["kind"] == "sink")
    middle = [s for s in sources if s is not first_source] + props + [s for s in sinks if s is not last_sink]
    return [first_source, *middle[:MAX_TRACE_STEPS - 2], last_sink]

_SEMGREP_SEV = {
    "ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
}
_NO_LINES = {"", "requires login", "requires_login"}


def semgrep_severity(severity: str | None, metadata: dict[str, Any] | None) -> Severity:
    base = _SEMGREP_SEV.get((severity or "").upper(), Severity.LOW)
    meta = metadata or {}
    if (
        base == Severity.HIGH
        and str(meta.get("impact", "")).upper() == "HIGH"
        and str(meta.get("likelihood", "")).upper() == "HIGH"
    ):
        return Severity.CRITICAL
    return base


def _first_cwe(value: Any) -> str | None:
    items = [value] if isinstance(value, (str, int)) else (value or [])
    for item in items:
        cwe = normalize_cwe(item)
        if cwe:
            return cwe
    return None


def parse_semgrep(data: dict[str, Any], root: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    file_cache: dict[str, list[str] | None] = {}
    for r in data.get("results", []) or []:
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        check_id = r.get("check_id", "semgrep.unknown")
        file = relativize(r.get("path", ""), root)
        suffix = _file_suffix(file)
        start = (r.get("start") or {}).get("line")
        end = (r.get("end") or {}).get("line") or start

        cwe = _first_cwe(meta.get("cwe"))
        owasp = resolve_owasp(cwe, meta.get("owasp"))

        tool_lines = extra.get("lines")
        tool_lines = "" if (tool_lines or "").strip().lower() in _NO_LINES else tool_lines
        snip = read_snippet(root, file, start, end, cache=file_cache)
        snippet_text = redact_text(snip.text or tool_lines, suffix=suffix)
        matched = redact_text(snip.matched or tool_lines, suffix=suffix)

        refs = meta.get("references") or []
        if isinstance(refs, str):
            refs = [refs]
        trace = parse_dataflow_trace(extra.get("dataflow_trace"), root)
        raw_fix = extra.get("fix")
        safe_fix = redact_text(raw_fix, suffix=suffix) if isinstance(raw_fix, str) else None
        raw_conf = meta.get("confidence")
        confidence = str(raw_conf).strip().upper() or None if raw_conf is not None else None
        findings.append(
            NormalizedFinding(
                tool=Tool.SEMGREP,
                rule_id=check_id,
                severity=semgrep_severity(extra.get("severity"), meta),
                title=_humanize(check_id.rsplit(".", 1)[-1]),
                description=redact_text(str(extra.get("message") or ""), suffix=suffix),
                cwe=cwe,
                owasp=owasp,
                file=file,
                line=start,
                end_line=end,
                code_snippet=snippet_text,
                snippet_start_line=snip.start_line if snip.text else start,
                remediation=remediation_for(cwe=cwe, owasp=owasp, fix=safe_fix),
                confidence=confidence,
                tags=["taint-confirmed"] if trace else [],
                trace=trace,
                references=[str(x) for x in refs][:5],
                fingerprint=compute_fingerprint("semgrep", check_id, file, matched),
            )
        )
    return findings


# --------------------------------------------------------------------------- OSV

OSV_OWASP = OWASP_2021["A06"]

_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """CVSS v3.0/v3.1 base score from a vector string, or None if not parseable (e.g. v4)."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        iss = 1 - (1 - _CVSS3_CIA[m["C"]]) * (1 - _CVSS3_CIA[m["I"]]) * (1 - _CVSS3_CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        pr = (_CVSS3_PR_C if scope_changed else _CVSS3_PR_U)[m["PR"]]
        exploit = 8.22 * _CVSS3_AV[m["AV"]] * _CVSS3_AC[m["AC"]] * pr * _CVSS3_UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if scope_changed else impact + exploit
    return _roundup(min(total, 10.0))


def score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


_GHSA_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM,
             "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


def osv_severity(vuln: dict[str, Any]) -> Severity:
    db = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db, str) and db.upper() in _GHSA_SEV:
        return _GHSA_SEV[db.upper()]
    for entry in vuln.get("severity", []) or []:
        score = cvss3_base_score(str(entry.get("score", "")))
        if score is not None:
            return score_to_severity(score)
    return Severity.MEDIUM  # advisory exists but carries no rating: be conservative-neutral


_VER_SPLIT = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$", re.IGNORECASE)


def _norm_pkg(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def _version_key(v: str) -> tuple[tuple[int, ...], int, str]:
    m = _VER_SPLIT.match(v.strip())
    if not m:
        nums = tuple(int(p) for p in re.findall(r"\d+", v)[:6]) or (0,)
        return (nums, 1, "")
    core = [int(p) for p in m.group(1).split(".")[:6]]
    while len(core) > 1 and core[-1] == 0:
        core.pop()
    rest = m.group(2).strip()
    is_pre = bool(rest) and not rest.startswith("+") and not rest.lower().startswith((".post", "post"))
    return (tuple(core), 0 if is_pre else 1, rest.lower())


def fixed_version(vuln: dict[str, Any], package: str, ecosystem: str, current: str) -> str | None:
    """Smallest advertised fixed version greater than ``current`` for this package."""
    target_pkg = _norm_pkg(package, ecosystem)
    fixes: list[str] = []
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or _norm_pkg(str(pkg.get("name", "")), ecosystem) != target_pkg:
            continue
        for rng in aff.get("ranges", []) or []:
            if str(rng.get("type", "")).upper() == "GIT":
                continue  # commit hashes are not package release versions
            for ev in rng.get("events", []) or []:
                if "fixed" in ev and ev["fixed"]:
                    fixes.append(str(ev["fixed"]))
    if not fixes:
        return None
    cur = _version_key(current)
    newer = sorted((f for f in fixes if _version_key(f) > cur), key=_version_key)
    return newer[0] if newer else None


def parse_osv_vuln(
    vuln: dict[str, Any],
    *,
    package: str,
    ecosystem: str,
    version: str,
    manifest_file: str,
    manifest_line: int | None,
    manifest_text: str = "",
    tags: list[str] | None = None,
    via: tuple[str, ...] = (),
) -> NormalizedFinding:
    vuln_id = vuln.get("id", "OSV-UNKNOWN")
    summary = (vuln.get("summary") or "").strip()
    details = (vuln.get("details") or "").strip()
    if not summary:
        summary = details.splitlines()[0][:140] if details else "Known vulnerability"
    aliases = [a for a in vuln.get("aliases", []) or [] if a != vuln_id]

    cwe_ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
    cwe = _first_cwe(cwe_ids)

    fixed = fixed_version(vuln, package, ecosystem, version)
    if fixed:
        remediation = f"Upgrade `{package}` from {version} to {fixed} or later."
    else:
        remediation = (
            f"No fixed version is listed for `{package}`. Check the advisory, apply the "
            "documented mitigation, or replace the package."
        )

    if len(via) > 1:  # transitive: say which direct dependency to look at
        remediation += (
            f"\n\nIntroduced through: {' > '.join(via)}. Upgrade `{via[0]}` to a release that depends on a "
            f"fixed `{package}`, or force a patched version with an `overrides` entry in package.json."
        )
    desc_parts = [summary]
    if aliases:
        desc_parts.append("Also known as: " + ", ".join(aliases[:5]) + ".")
    if details and details != summary:
        desc_parts.append(details[:600])

    refs = [r.get("url") for r in vuln.get("references", []) or [] if r.get("url")]
    return NormalizedFinding(
        tool=Tool.OSV,
        rule_id=vuln_id,
        severity=osv_severity(vuln),
        title=f"{package}@{version}: {summary}"[:200],
        description="\n".join(desc_parts),
        cwe=cwe,
        owasp=OSV_OWASP,
        file=manifest_file,
        line=manifest_line,
        end_line=manifest_line,
        code_snippet=manifest_text,
        snippet_start_line=manifest_line,
        remediation=remediation,
        confidence="HIGH",
        tags=list(tags or []),
        references=refs[:5],
        fingerprint=compute_fingerprint("osv", vuln_id, manifest_file, f"{ecosystem}:{package}@{version}"),
    )

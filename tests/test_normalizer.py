import os

import pytest

from app.normalizer.cwe_owasp_map import normalize_owasp, owasp_for_cwe, resolve_owasp
from app.normalizer.remediation import GENERIC, remediation_for
from app.normalizer.schema import (
    MAX_SNIPPET_CHARS,
    NormalizedFinding,
    Severity,
    Tool,
    compute_fingerprint,
    normalize_cwe,
)
from app.normalizer.snippets import read_snippet, relativize, safe_file


# ------------------------------------------------------------------ CWE / OWASP
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("CWE-89", "CWE-89"),
        ("cwe-89", "CWE-89"),
        ("89", "CWE-89"),
        (89, "CWE-89"),
        ("CWE-78: Improper Neutralization of Special Elements used in an OS Command", "CWE-78"),
        ("CWE-0079", "CWE-79"),
        (None, None),
        ("", None),
        ("no digits here", None),
    ],
)
def test_normalize_cwe(raw, expected):
    assert normalize_cwe(raw) == expected


@pytest.mark.parametrize(
    "cwe,owasp",
    [
        ("CWE-89", "A03:2021 - Injection"),
        ("CWE-79", "A03:2021 - Injection"),
        ("CWE-78", "A03:2021 - Injection"),
        ("CWE-327", "A02:2021 - Cryptographic Failures"),
        ("CWE-798", "A07:2021 - Identification and Authentication Failures"),
        ("CWE-22", "A01:2021 - Broken Access Control"),
        ("CWE-502", "A08:2021 - Software and Data Integrity Failures"),
        ("CWE-918", "A10:2021 - Server-Side Request Forgery"),
        ("CWE-1104", "A06:2021 - Vulnerable and Outdated Components"),
        ("CWE-99999", None),
        (None, None),
    ],
)
def test_owasp_for_cwe(cwe, owasp):
    assert owasp_for_cwe(cwe) == owasp


def test_normalize_owasp_prefers_2021_tag():
    tags = ["A01:2017 - Injection", "A03:2021 - Injection"]
    assert normalize_owasp(tags) == "A03:2021 - Injection"


def test_normalize_owasp_converts_2017_only():
    # 2017 A1 (Injection) -> 2021 A03; 2017 A7 (XSS) -> 2021 A03; 2017 A5 (Access Control) -> A01
    assert normalize_owasp(["A1:2017 - Injection"]) == "A03:2021 - Injection"
    assert normalize_owasp("A07:2017 - Cross-Site Scripting (XSS)") == "A03:2021 - Injection"
    assert normalize_owasp(["A05:2017 - Broken Access Control"]) == "A01:2021 - Broken Access Control"


def test_normalize_owasp_garbage():
    assert normalize_owasp(None) is None
    assert normalize_owasp(["nonsense"]) is None


def test_resolve_owasp_metadata_beats_cwe():
    assert resolve_owasp("CWE-89", ["A05:2021 - Security Misconfiguration"]).startswith("A05")
    assert resolve_owasp("CWE-89", None).startswith("A03")
    assert resolve_owasp(None, None) is None


# ------------------------------------------------------------------ remediation
def test_remediation_lookup_order():
    assert "assert" in remediation_for(rule_id="B101", cwe="CWE-703")          # rule wins
    assert "parameterised" in remediation_for(cwe="CWE-89")                    # then CWE
    assert "Deny access" in remediation_for(owasp="A01:2021 - Broken Access Control")  # then OWASP
    assert remediation_for() == GENERIC                                        # then generic


def test_remediation_appends_tool_fix():
    text = remediation_for(cwe="CWE-601", fix="res.redirect(safeUrl)")
    assert "Suggested change: res.redirect(safeUrl)" in text


# ------------------------------------------------------------------ fingerprints
def test_fingerprint_is_whitespace_insensitive_and_deterministic():
    a = compute_fingerprint("bandit", "B602", "app.py", "subprocess.call(cmd,   shell=True)")
    b = compute_fingerprint("bandit", "B602", "app.py", "subprocess.call(cmd, shell=True)\n")
    assert a == b and len(a) == 32


def test_fingerprint_differs_by_rule_file_tool_and_code():
    base = compute_fingerprint("bandit", "B602", "app.py", "x")
    assert base != compute_fingerprint("semgrep", "B602", "app.py", "x")
    assert base != compute_fingerprint("bandit", "B603", "app.py", "x")
    assert base != compute_fingerprint("bandit", "B602", "other.py", "x")
    assert base != compute_fingerprint("bandit", "B602", "app.py", "y")


def test_fingerprint_ignores_line_number():
    def make(line):
        return NormalizedFinding(tool=Tool.BANDIT, rule_id="B602", severity=Severity.HIGH,
                                 file="app.py", line=line, code_snippet="os.system(cmd)")
    assert make(10).fingerprint == make(250).fingerprint


# ------------------------------------------------------------------ schema validators
def test_schema_normalises_fields():
    f = NormalizedFinding(
        tool="semgrep", rule_id="r", severity="HIGH", file="./src\\app.py", cwe="cwe-79", line=3,
        code_snippet="x" * (MAX_SNIPPET_CHARS + 500),
    )
    assert f.tool is Tool.SEMGREP and f.severity is Severity.HIGH
    assert f.file == "src/app.py"
    assert f.cwe == "CWE-79"
    assert len(f.code_snippet) == MAX_SNIPPET_CHARS
    assert f.fingerprint


def test_schema_strips_absolute_path_prefix_and_rejects_bad_severity():
    assert NormalizedFinding(tool="bandit", rule_id="r", severity="LOW", file="/etc/passwd").file == "etc/passwd"
    with pytest.raises(ValueError):
        NormalizedFinding(tool="bandit", rule_id="r", severity="SUPER", file="a.py")


def test_severity_rank_ordering():
    ranks = [s.rank for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)]
    assert ranks == sorted(ranks, reverse=True)


# ------------------------------------------------------------------ snippets & paths
def test_relativize(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("x")
    assert relativize(str(tmp_path / "pkg" / "a.py"), tmp_path) == "pkg/a.py"
    assert relativize("pkg/a.py", tmp_path) == "pkg/a.py"
    assert relativize("./pkg/a.py", tmp_path) == "pkg/a.py"
    # outside the repo: never leak host paths
    assert relativize("/etc/passwd", tmp_path) == "passwd"
    assert relativize("../../etc/shadow", tmp_path) == "shadow"


def test_read_snippet_context_and_matched(tmp_path):
    (tmp_path / "f.py").write_text("\n".join(f"line{i}" for i in range(1, 11)))
    s = read_snippet(tmp_path, "f.py", 5, 6, context=2)
    assert s.start_line == 3
    assert s.text.splitlines() == ["line3", "line4", "line5", "line6", "line7", "line8"]
    assert s.matched == "line5\nline6"


def test_read_snippet_edges(tmp_path):
    (tmp_path / "f.py").write_text("a\nb\nc")
    assert read_snippet(tmp_path, "f.py", 1, context=2).start_line == 1
    assert read_snippet(tmp_path, "f.py", 99).text == ""
    assert read_snippet(tmp_path, "missing.py", 1).text == ""
    assert read_snippet(tmp_path, "f.py", None).text == ""


def test_snippet_reader_blocks_traversal_and_symlinks(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP SECRET")
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside, repo / "link.txt")
    assert safe_file(repo, "link.txt") is None
    assert safe_file(repo, "../outside.txt") is None
    assert read_snippet(repo, "../outside.txt", 1).text == ""
    assert read_snippet(repo, "link.txt", 1).text == ""

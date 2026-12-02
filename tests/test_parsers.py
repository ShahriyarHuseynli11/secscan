"""Parser tests using *recorded real output* from Bandit and Semgrep (tests/fixtures/*_raw.json)
and representative OSV advisory records."""
from pathlib import Path

import pytest

from app.normalizer.parsers import (
    _clean_bandit_code,
    bandit_severity,
    cvss3_base_score,
    fixed_version,
    osv_severity,
    parse_bandit,
    parse_osv_vuln,
    parse_semgrep,
    score_to_severity,
    semgrep_severity,
)
from app.normalizer.schema import Severity, Tool


# ------------------------------------------------------------------ Bandit
def test_bandit_severity_mapping():
    assert bandit_severity("HIGH", "HIGH") is Severity.CRITICAL
    assert bandit_severity("HIGH", "MEDIUM") is Severity.HIGH
    assert bandit_severity("MEDIUM", "HIGH") is Severity.MEDIUM
    assert bandit_severity("LOW", "HIGH") is Severity.LOW
    assert bandit_severity(None, None) is Severity.LOW


def test_clean_bandit_code_strips_line_numbers():
    text, first = _clean_bandit_code("16     cmd = x\n17     return run(cmd)\n")
    assert first == 16
    assert text.splitlines() == ["    cmd = x", "    return run(cmd)"]
    assert _clean_bandit_code(None) == ("", None)


def test_parse_recorded_bandit_output(sample_repo, load_recorded):
    findings = parse_bandit(load_recorded("bandit_raw.json", sample_repo), sample_repo)
    assert len(findings) == 11
    assert all(f.tool is Tool.BANDIT for f in findings)
    by_rule = {f.rule_id: f for f in findings}

    shell = by_rule["B602"]  # subprocess shell=True, HIGH/HIGH
    assert shell.severity is Severity.CRITICAL
    assert shell.cwe == "CWE-78" and shell.owasp == "A03:2021 - Injection"
    assert shell.file == "app.py"            # relative, no host paths
    assert shell.line == 17
    assert "shell=True" in shell.code_snippet
    assert shell.snippet_start_line is not None and shell.snippet_start_line <= 17
    assert "shell=True" in shell.remediation  # rule-specific advice
    assert shell.fingerprint and shell.confidence == "HIGH"

    assert by_rule["B105"].severity is Severity.LOW          # hardcoded password string
    assert by_rule["B608"].cwe == "CWE-89"
    assert by_rule["B201"].severity is Severity.HIGH          # flask debug, HIGH/MEDIUM
    assert by_rule["B113"].owasp is None                      # CWE-400 not in OWASP mapping
    # Snippet includes surrounding context, not just the flagged line
    assert len(shell.code_snippet.splitlines()) >= 3


def test_bandit_falls_back_to_tool_snippet_when_source_missing(load_recorded, tmp_path):
    ghost_root = tmp_path / "does-not-exist"
    findings = parse_bandit(load_recorded("bandit_raw.json", ghost_root), ghost_root)
    shell = next(f for f in findings if f.rule_id == "B602")
    assert "shell=True" in shell.code_snippet
    assert not shell.code_snippet.lstrip().startswith("17")  # line-number prefix stripped
    assert shell.snippet_start_line == 16


def test_bandit_fingerprint_stable_when_code_moves(tmp_path):
    def run(prefix_lines):
        root = tmp_path / f"r{prefix_lines}"
        root.mkdir()
        (root / "a.py").write_text("\n" * prefix_lines + "os.system(cmd)\n")
        raw = {"results": [{
            "filename": str(root / "a.py"), "line_number": prefix_lines + 1, "line_range": [prefix_lines + 1],
            "test_id": "B605", "test_name": "start_process_with_a_shell", "issue_text": "shell",
            "issue_severity": "HIGH", "issue_confidence": "HIGH", "issue_cwe": {"id": 78}, "code": "",
        }]}
        return parse_bandit(raw, root)[0]
    a, b = run(0), run(40)
    assert a.line != b.line and a.fingerprint == b.fingerprint


def test_bandit_empty_and_malformed():
    assert parse_bandit({}, Path("/x")) == []
    assert parse_bandit({"results": None}, Path("/x")) == []


# ------------------------------------------------------------------ Semgrep
def test_semgrep_severity_mapping():
    assert semgrep_severity("ERROR", {}) is Severity.HIGH
    assert semgrep_severity("WARNING", {}) is Severity.MEDIUM
    assert semgrep_severity("INFO", {}) is Severity.LOW
    assert semgrep_severity("ERROR", {"impact": "HIGH", "likelihood": "HIGH"}) is Severity.CRITICAL
    assert semgrep_severity("ERROR", {"impact": "HIGH", "likelihood": "LOW"}) is Severity.HIGH
    assert semgrep_severity("WARNING", {"impact": "HIGH", "likelihood": "HIGH"}) is Severity.MEDIUM
    assert semgrep_severity("???", None) is Severity.LOW


def test_parse_recorded_semgrep_output(sample_repo, load_recorded):
    findings = parse_semgrep(load_recorded("semgrep_raw.json", sample_repo), sample_repo)
    assert len(findings) == 3
    by_rule = {f.rule_id: f for f in findings}

    shell = by_rule["local.python.subprocess-shell-true"]
    assert shell.tool is Tool.SEMGREP and shell.severity is Severity.CRITICAL  # ERROR + HIGH/HIGH
    assert shell.cwe == "CWE-78" and shell.owasp == "A03:2021 - Injection"
    assert shell.file == "app.py" and shell.line == 17
    assert shell.confidence == "HIGH"
    assert shell.references == ["https://owasp.org/Top10/A03_2021-Injection/"]
    assert shell.title == "Subprocess shell true"

    ev = by_rule["local.javascript.eval-injection"]
    assert ev.severity is Severity.MEDIUM
    assert ev.cwe == "CWE-95"                       # metadata.cwe given as a plain string
    assert ev.owasp == "A03:2021 - Injection"       # only a 2017 tag in metadata -> converted

    redirect = by_rule["local.javascript.open-redirect"]
    assert redirect.severity is Severity.LOW
    assert redirect.owasp == "A01:2021 - Broken Access Control"  # derived from CWE-601
    assert "Suggested change: res.redirect(safeUrl)" in redirect.remediation


def test_semgrep_requires_login_lines_are_ignored(tmp_path):
    raw = {"results": [{
        "check_id": "x.y.rule", "path": str(tmp_path / "gone.js"),
        "start": {"line": 3}, "end": {"line": 3},
        "extra": {"message": "m", "severity": "ERROR", "lines": "requires login", "metadata": {}},
    }]}
    f = parse_semgrep(raw, tmp_path)[0]
    assert f.code_snippet == ""
    assert f.file == "gone.js"


def test_semgrep_first_valid_cwe_from_list():
    raw = {"results": [{
        "check_id": "a.b", "path": "x.py", "start": {"line": 1}, "end": {"line": 1},
        "extra": {"message": "m", "severity": "WARNING", "lines": "code",
                  "metadata": {"cwe": ["junk", "CWE-89: SQL Injection", "CWE-20"]}},
    }]}
    assert parse_semgrep(raw, Path("/nowhere"))[0].cwe == "CWE-89"


# ------------------------------------------------------------------ CVSS / OSV
@pytest.mark.parametrize(
    "vector,score",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # classic reflected XSS
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss3_base_score(vector, score):
    assert cvss3_base_score(vector) == score


def test_cvss_unparseable():
    assert cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert cvss3_base_score("garbage") is None
    assert cvss3_base_score("CVSS:3.1/AV:X") is None
    assert cvss3_base_score("") is None


@pytest.mark.parametrize("score,sev", [(10, Severity.CRITICAL), (9.0, Severity.CRITICAL), (8.9, Severity.HIGH),
                                       (7.0, Severity.HIGH), (6.9, Severity.MEDIUM), (4.0, Severity.MEDIUM),
                                       (3.9, Severity.LOW), (0, Severity.LOW)])
def test_score_to_severity(score, sev):
    assert score_to_severity(score) is sev


def test_osv_severity_sources(osv_vuln):
    assert osv_severity(osv_vuln("osv_ghsa_lodash.json")) is Severity.HIGH      # GHSA label
    assert osv_severity(osv_vuln("osv_pysec_pyyaml.json")) is Severity.CRITICAL  # CVSS 9.8
    assert osv_severity(osv_vuln("osv_no_fix.json")) is Severity.MEDIUM          # no rating at all
    assert osv_severity({"database_specific": {"severity": "MODERATE"}}) is Severity.MEDIUM


def test_fixed_version_picks_next_fix(osv_vuln):
    v = osv_vuln("osv_ghsa_lodash.json")
    assert fixed_version(v, "lodash", "npm", "4.17.15") == "4.17.19"
    assert fixed_version(v, "other-pkg", "npm", "1.0.0") is None
    assert fixed_version(v, "lodash", "PyPI", "4.17.15") is None  # ecosystem mismatch
    multi = {"affected": [{"package": {"name": "x", "ecosystem": "npm"}, "ranges": [
        {"events": [{"introduced": "0"}, {"fixed": "1.2.5"}]},
        {"events": [{"introduced": "2.0.0"}, {"fixed": "2.1.3"}]},
    ]}]}
    assert fixed_version(multi, "x", "npm", "1.0.0") == "1.2.5"
    assert fixed_version(multi, "x", "npm", "2.0.1") == "2.1.3"


def test_parse_osv_vuln_ghsa(osv_vuln):
    f = parse_osv_vuln(osv_vuln("osv_ghsa_lodash.json"), package="lodash", ecosystem="npm",
                       version="4.17.15", manifest_file="package.json", manifest_line=6,
                       manifest_text='"lodash": "^4.17.15",')
    assert f.tool is Tool.OSV and f.rule_id == "GHSA-p6mc-m468-83gw"
    assert f.severity is Severity.HIGH
    assert f.cwe == "CWE-1321"
    assert f.owasp == "A06:2021 - Vulnerable and Outdated Components"
    assert f.file == "package.json" and f.line == 6
    assert f.title.startswith("lodash@4.17.15: Prototype Pollution")
    assert "Upgrade `lodash` from 4.17.15 to 4.17.19" in f.remediation
    assert "CVE-2020-8203" in f.description
    assert len(f.references) == 2


def test_parse_osv_vuln_pysec_no_summary(osv_vuln):
    f = parse_osv_vuln(osv_vuln("osv_pysec_pyyaml.json"), package="pyyaml", ecosystem="PyPI",
                       version="5.3", manifest_file="requirements.txt", manifest_line=2)
    assert f.severity is Severity.CRITICAL
    assert f.title.startswith("pyyaml@5.3: A vulnerability in the full_load")  # summary from details
    assert "to 5.4" in f.remediation
    assert "GHSA-8q59-q68h-6hv4" in f.description


def test_parse_osv_vuln_without_fix(osv_vuln):
    f = parse_osv_vuln(osv_vuln("osv_no_fix.json"), package="left-pad", ecosystem="npm",
                       version="1.0.0", manifest_file="package.json", manifest_line=None)
    assert "No fixed version" in f.remediation


def test_osv_fingerprint_independent_of_line(osv_vuln):
    kwargs = dict(package="lodash", ecosystem="npm", version="4.17.15", manifest_file="package.json")
    a = parse_osv_vuln(osv_vuln("osv_ghsa_lodash.json"), manifest_line=5, **kwargs)
    b = parse_osv_vuln(osv_vuln("osv_ghsa_lodash.json"), manifest_line=50, **kwargs)
    assert a.fingerprint == b.fingerprint


# ------------------------------------------------------------------ credential redaction
SECRET = "Sup3rS3cretPassw0rd!"


def test_bandit_password_findings_never_contain_the_secret(sample_repo, load_recorded):
    findings = parse_bandit(load_recorded("bandit_raw.json", sample_repo), sample_repo)
    b105 = next(f for f in findings if f.rule_id == "B105")
    for text in (b105.code_snippet, b105.description, b105.title, b105.remediation):
        assert SECRET not in text
    assert "Sup3****" in b105.code_snippet           # short prefix kept for orientation
    assert "Sup3" in b105.description and "****" in b105.description
    assert all(SECRET not in f.code_snippet for f in findings)


def test_bandit_literal_masking_covers_short_passwords(tmp_path):
    (tmp_path / "a.py").write_text('import db\nconn = db.connect(host="h", password="admin1")\nx = "keep"\n')
    raw = {"results": [{
        "filename": str(tmp_path / "a.py"), "line_number": 2, "line_range": [2], "test_id": "B106",
        "test_name": "hardcoded_password_funcarg", "issue_text": "Possible hardcoded password: 'admin1'",
        "issue_severity": "LOW", "issue_confidence": "MEDIUM", "issue_cwe": {"id": 259}, "code": "",
    }]}
    f = parse_bandit(raw, tmp_path)[0]
    assert "admin1" not in f.code_snippet and "admin1" not in f.description
    assert '"keep"' in f.code_snippet                 # context lines are left intact


def test_secret_in_snippet_does_not_change_fingerprint_stability(tmp_path):
    def run(secret):
        (tmp_path / "a.py").write_text(f'PASSWORD = "{secret}"\n')
        raw = {"results": [{"filename": str(tmp_path / "a.py"), "line_number": 1, "line_range": [1],
                            "test_id": "B105", "test_name": "x", "issue_text": f"Possible hardcoded password: '{secret}'",
                            "issue_severity": "LOW", "issue_confidence": "MEDIUM", "issue_cwe": {"id": 259}, "code": ""}]}
        return parse_bandit(raw, tmp_path)[0]
    a, b = run("Sup3rS3cretPassw0rd!"), run("Sup3DIFFERENTtail99!")
    assert a.fingerprint == b.fingerprint             # fingerprint derives from the redacted text only


def test_semgrep_snippet_and_message_are_redacted(tmp_path):
    token = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    (tmp_path / "x.js").write_text(f'const t = "{token}";\n')
    raw = {"results": [{"check_id": "r.leak", "path": str(tmp_path / "x.js"),
                        "start": {"line": 1}, "end": {"line": 1},
                        "extra": {"message": f"Leaked {token}", "severity": "ERROR",
                                  "lines": f'const t = "{token}";', "metadata": {}}}]}
    f = parse_semgrep(raw, tmp_path)[0]
    assert token not in f.code_snippet and token not in f.description


# ------------------------------------------------------------------ Bandit import-only tagging
def test_bandit_import_only_rules_are_tagged(sample_repo, load_recorded):
    findings = parse_bandit(load_recorded("bandit_raw.json", sample_repo), sample_repo)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["B403"].tags == ["import-only"] and by_rule["B404"].tags == ["import-only"]
    for rule in ("B602", "B608", "B324", "B501", "B506", "B201", "B105", "B113", "B301"):
        assert by_rule[rule].tags == [], rule          # real calls are never tagged
    assert by_rule["B403"].severity is Severity.LOW      # parsers don't alter severity or confidence
    assert by_rule["B403"].confidence == "HIGH"


def test_import_only_set_matches_installed_bandit():
    from app.normalizer.parsers import BANDIT_IMPORT_ONLY_RULES as RULES
    assert {"B401", "B402", "B403", "B404", "B405", "B406", "B407", "B408", "B409", "B411", "B412", "B415"} <= RULES
    assert "B413" not in RULES                           # import of an unmaintained crypto lib still matters
    assert not any(r.startswith(("B1", "B2", "B3", "B5", "B6", "B7")) for r in RULES)   # only the B4xx import family


def test_osv_finding_carries_tags(osv_vuln):
    f = parse_osv_vuln(osv_vuln("osv_ghsa_lodash.json"), package="lodash", ecosystem="npm", version="4.17.15",
                       manifest_file="package.json", manifest_line=6, tags=["dev-dependency", "unpinned-range"])
    assert f.tags == ["dev-dependency", "unpinned-range"]
    assert parse_osv_vuln(osv_vuln("osv_no_fix.json"), package="p", ecosystem="npm", version="1.0.0",
                          manifest_file="p.json", manifest_line=None).tags == []


# ------------------------------------------------------------------ Semgrep taint traces (real recorded output)
def test_parse_recorded_taint_trace(taint_repo, load_recorded):
    from app.normalizer.parsers import parse_dataflow_trace  # noqa: F401
    (f,) = parse_semgrep(load_recorded("semgrep_taint_raw.json", taint_repo), taint_repo)
    assert f.rule_id == "taint.javascript.eval-injection" and f.line == 7
    assert f.tags == ["taint-confirmed"]
    assert [(s["kind"], s["line"], s["code"]) for s in f.trace] == [
        ("source", 5, "req.query.expr"), ("propagation", 5, "expr"), ("propagation", 6, "cleaned"),
        ("sink", 7, "eval(cleaned)"),
    ]
    assert all(s["file"] == "app.js" for s in f.trace)          # repo-relative, no host paths
    assert f.cwe == "CWE-95" and f.severity is Severity.CRITICAL


def test_non_taint_findings_have_no_trace(sample_repo, load_recorded):
    findings = parse_semgrep(load_recorded("semgrep_raw.json", sample_repo), sample_repo)
    assert all(f.trace == [] and "taint-confirmed" not in f.tags for f in findings)


@pytest.mark.parametrize("trace", [None, "x", [], {}, {"taint_source": None, "taint_sink": None},
                                   {"taint_source": ["CliLoc", [{"path": "a.js", "start": {"line": 1}}, "src"]]}])   # no sink
def test_incomplete_or_malformed_traces_are_dropped(trace, tmp_path):
    from app.normalizer.parsers import parse_dataflow_trace
    assert parse_dataflow_trace(trace, tmp_path) == []


def test_trace_accepts_dict_form_caps_steps_and_redacts(tmp_path):
    from app.normalizer.parsers import MAX_TRACE_STEPS, parse_dataflow_trace
    loc = lambda n: {"path": str(tmp_path / "a.js"), "start": {"line": n}}   # noqa: E731
    token = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    trace = {"taint_source": {"location": loc(1), "content": f'token = "{token}"'},
             "intermediate_vars": [{"location": loc(i), "content": f"v{i}"} for i in range(2, 60)],
             "taint_sink": ["CliLoc", [loc(99), "sink(x)"]]}
    steps = parse_dataflow_trace(trace, tmp_path)
    assert len(steps) == MAX_TRACE_STEPS and steps[0]["kind"] == "source"
    assert token not in steps[0]["code"]                      # secrets never leak through trace snippets

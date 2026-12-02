"""Cross-tool correlation (core/correlate.py)."""
import pytest

from app.core.correlate import MAX_BUCKET, correlate
from app.normalizer.context import adjusted_confidence
from app.normalizer.schema import NormalizedFinding, Severity, Tool


def F(tool, rule, file="a.py", line=10, end=None, cwe="CWE-78", sev=Severity.HIGH, conf="MEDIUM", **kw):
    return NormalizedFinding(tool=tool, rule_id=rule, severity=sev, file=file, line=line, end_line=end or line, cwe=cwe,
                             confidence=conf, code_snippet=f"{Tool(tool).value}-{rule}", description=f"{rule} says so", **kw)


def test_same_issue_from_two_tools_becomes_one_finding():
    out, merged = correlate([F(Tool.BANDIT, "B602"), F(Tool.SEMGREP, "sg.shell")])
    assert merged == 1 and len(out) == 1
    f = out[0]
    assert f.tool is Tool.BANDIT and f.rule_id == "B602"                  # tie on severity -> Bandit wins
    assert f.corroboration == [{"tool": "semgrep", "rule_id": "sg.shell", "severity": "HIGH"}]
    assert "corroborated" in f.tags and "Also reported by: semgrep (sg.shell)" in f.description
    assert f.merged_fingerprints and f.fingerprint not in f.merged_fingerprints


def test_most_severe_finding_is_primary_and_keeps_its_own_details():
    low = F(Tool.BANDIT, "B105", sev=Severity.LOW, cwe="CWE-259")
    high = F(Tool.SECRETS, "hardcoded-password", sev=Severity.HIGH, cwe="CWE-798")
    (f,), _ = correlate([low, high])
    assert f.tool is Tool.SECRETS and f.severity is Severity.HIGH
    assert f.corroboration[0]["rule_id"] == "B105"                         # CWE-259 and CWE-798 are one family
    assert f.code_snippet == "secrets-hardcoded-password"


@pytest.mark.parametrize("a,b,should_merge", [
    (dict(line=10), dict(line=10), True),
    (dict(line=10), dict(line=11), True),                                  # +1 line of slack
    (dict(line=10), dict(line=12), False),
    (dict(line=10, end=14), dict(line=13), True),                          # ranges overlap
    (dict(line=10, end=14), dict(line=15), True),                          # touching within slack
    (dict(line=10, end=14), dict(line=16), False),
    (dict(file="a.py"), dict(file="b.py"), False),                         # different file
    (dict(cwe="CWE-78"), dict(cwe="CWE-89"), False),                       # different weakness
    (dict(cwe="CWE-259"), dict(cwe="CWE-798"), True),                      # same family
    (dict(cwe="CWE-77"), dict(cwe="CWE-78"), True),
    (dict(cwe="CWE-94"), dict(cwe="CWE-95"), True),
    (dict(cwe="CWE-79"), dict(cwe="CWE-89"), False),
    (dict(cwe=None), dict(cwe=None), False),                               # no CWE: never guess
    (dict(line=None), dict(line=None), False),                             # no location: never guess
])
def test_matching_rules(a, b, should_merge):
    out, merged = correlate([F(Tool.BANDIT, "r1", **a), F(Tool.SEMGREP, "r2", **b)])
    assert (merged == 1) is should_merge and len(out) == (1 if should_merge else 2)


def test_same_tool_duplicates_are_not_merged():
    out, merged = correlate([F(Tool.SEMGREP, "r1"), F(Tool.SEMGREP, "r2")])
    assert merged == 0 and len(out) == 2


def test_osv_findings_never_correlate():
    a = F(Tool.OSV, "GHSA-1", file="package.json", cwe="CWE-79")
    b = F(Tool.OSV, "GHSA-2", file="package.json", cwe="CWE-79")
    c = F(Tool.SEMGREP, "sg", file="package.json", cwe="CWE-79")
    assert correlate([a, b, c]) == ([a, b, c], 0)


def test_three_tools_collapse_into_one():
    out, merged = correlate([F(Tool.SECRETS, "s", cwe="CWE-798"), F(Tool.BANDIT, "B105", cwe="CWE-259"),
                             F(Tool.SEMGREP, "sg", cwe="CWE-798")])
    assert merged == 2 and len(out) == 1
    assert [c["tool"] for c in out[0].corroboration] == ["semgrep", "secrets"]
    assert len(out[0].merged_fingerprints) == 2


def test_order_is_preserved_and_unrelated_findings_untouched():
    a, b = F(Tool.BANDIT, "x1", file="z.py"), F(Tool.BANDIT, "x2", file="a.py", line=1)
    dup1, dup2 = F(Tool.BANDIT, "B602", file="m.py"), F(Tool.SEMGREP, "sg", file="m.py")
    out, _ = correlate([a, dup1, b, dup2])
    assert [f.rule_id for f in out] == ["x1", "B602", "x2"]
    assert out[0] is a and out[2] is b


def test_positive_signals_travel_negative_ones_do_not():
    taint = F(Tool.SEMGREP, "taint", tags=["taint-confirmed"], trace=[{"kind": "source", "file": "a.py", "line": 9, "code": "x"}])
    imp = F(Tool.BANDIT, "B404", tags=["import-only"], sev=Severity.HIGH)
    (f,), _ = correlate([imp, taint])
    assert "taint-confirmed" in f.tags and f.trace and "import-only" in f.tags   # primary (Bandit) keeps its own tags
    plain = F(Tool.BANDIT, "B602")
    (g,), _ = correlate([plain, taint])
    assert "taint-confirmed" in g.tags and "import-only" not in g.tags and g.trace


def test_missing_cwe_owasp_and_references_are_filled_from_the_other_tool():
    a = F(Tool.BANDIT, "B602", owasp=None, references=["https://a"])
    b = F(Tool.SEMGREP, "sg", owasp="A03:2021 - Injection", references=["https://b", "https://a"])
    (f,), _ = correlate([a, b])
    assert f.owasp == "A03:2021 - Injection" and f.references == ["https://a", "https://b"]


def test_correlate_does_not_mutate_its_input():
    a, b = F(Tool.BANDIT, "B602"), F(Tool.SEMGREP, "sg")
    correlate([a, b])
    assert a.tags == [] and a.corroboration == [] and a.merged_fingerprints == []


def test_corroboration_raises_confidence_via_context_policy():
    (f,), _ = correlate([F(Tool.BANDIT, "B602", conf="MEDIUM"), F(Tool.SEMGREP, "sg", conf="MEDIUM")])
    assert adjusted_confidence(f.confidence, f.tags) == "HIGH"


def test_huge_buckets_are_skipped_instead_of_going_quadratic():
    many = [F(Tool.SEMGREP, f"r{i}", line=i * 5) for i in range(MAX_BUCKET + 1)] + [F(Tool.BANDIT, "b", line=5)]
    out, merged = correlate(many)
    assert merged == 0 and len(out) == len(many)


def test_empty_and_single():
    assert correlate([]) == ([], 0)
    one = F(Tool.BANDIT, "B602")
    assert correlate([one]) == ([one], 0)

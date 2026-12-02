"""Context tags -> confidence policy (normalizer/context.py)."""
import pytest

from app.normalizer.context import (
    KNOWN_TAGS, TAG_INFO, adjusted_confidence, apply_context_adjustments, effective_confidence, path_context,
    step_down,
)
from app.normalizer.schema import NormalizedFinding, Severity, Tool


@pytest.mark.parametrize("path,expected", [
    ("tests/test_app.py", "test-code"), ("test/helpers.js", "test-code"), ("src/__tests__/a.tsx", "test-code"),
    ("cypress/fixtures/user.json", "test-code"), ("spec/models/user_spec.rb", "test-code"),
    ("pkg/server_test.go", "test-code"), ("web/app.test.js", "test-code"), ("web/app.spec.ts", "test-code"),
    ("conftest.py", "test-code"), ("src/test_helpers.py", "test-code"), ("src/mocks/api.js", "test-code"),
    ("examples/basic/app.js", "example-code"), ("docs/setup.md", "example-code"), ("README.md", "example-code"),
    (".env.example", "example-code"), ("config/app.yml.sample", "example-code"), ("demo/main.py", "example-code"),
    ("Tests\\Unit\\A.php", "test-code"),                       # Windows separators, mixed case
    ("src/app.py", None), ("app/routes/contributions.js", None), ("artifacts/cert/server.key", None),
    ("src/contest.py", None), ("src/latest/app.py", None), ("src/attestation.py", None),   # substrings are not enough
])
def test_path_context(path, expected):
    assert path_context(path) == expected


def test_test_code_wins_over_example_code():
    assert path_context("examples/tests/app.py") == "test-code"


def test_effective_confidence_and_step_down():
    assert effective_confidence(None) == "MEDIUM" and effective_confidence("weird") == "MEDIUM"
    assert effective_confidence("high") == "HIGH"
    assert step_down("HIGH") == "MEDIUM" and step_down("MEDIUM") == "LOW" and step_down("LOW") == "LOW"
    assert step_down("HIGH", 2) == "LOW" and step_down(None) == "LOW"


@pytest.mark.parametrize("conf,tags,expected", [
    ("HIGH", [], "HIGH"),                                  # no tags: untouched
    (None, [], None),                                      # ...including unknown
    ("HIGH", ["unpinned-range"], "MEDIUM"),
    ("HIGH", ["test-code"], "MEDIUM"),
    ("HIGH", ["example-code"], "MEDIUM"),
    ("MEDIUM", ["test-code"], "LOW"),
    ("HIGH", ["unpinned-range", "test-code"], "LOW"),      # step-down tags stack
    ("HIGH", ["unpinned-range", "test-code", "example-code"], "LOW"),   # floor at LOW
    ("HIGH", ["dev-dependency"], "LOW"),                   # capped, not stepped
    ("HIGH", ["import-only"], "LOW"),
    ("HIGH", ["dev-dependency", "unpinned-range"], "LOW"),
    (None, ["unpinned-range"], "LOW"),                     # unknown counts as MEDIUM first
    ("LOW", ["test-code"], "LOW"),
    ("HIGH", ["some-unknown-tag"], "HIGH"),                # unknown tags have no effect
])
def test_adjusted_confidence(conf, tags, expected):
    assert adjusted_confidence(conf, tags) == expected


def finding(file, conf="HIGH", tags=None, sev=Severity.HIGH):
    return NormalizedFinding(tool=Tool.SECRETS, rule_id="r", severity=sev, file=file, confidence=conf, tags=tags or [])


def test_apply_tags_by_location_and_adjusts_confidence():
    items = [finding("src/app.py"), finding("tests/fixtures/k.py"), finding("docs/guide.md", conf="MEDIUM"),
             finding("src/dev.py", tags=["import-only"])]
    apply_context_adjustments(items)
    assert [(f.tags, f.confidence) for f in items] == [
        ([], "HIGH"), (["test-code"], "MEDIUM"), (["example-code"], "LOW"), (["import-only"], "LOW"),
    ]


def test_severity_is_never_changed_and_findings_are_never_dropped():
    items = [finding("tests/a.py", sev=Severity.CRITICAL), finding("docs/b.md", sev=Severity.HIGH)]
    apply_context_adjustments(items)
    assert [f.severity for f in items] == [Severity.CRITICAL, Severity.HIGH] and len(items) == 2


def test_existing_tag_not_duplicated_and_vocabulary_is_documented():
    f = finding("tests/a.py", tags=["test-code"])
    apply_context_adjustments([f])
    assert f.tags == ["test-code"]
    assert set(KNOWN_TAGS) == set(TAG_INFO) and all(TAG_INFO.values())


def test_schema_tags_are_normalised():
    f = NormalizedFinding(tool="osv", rule_id="r", severity="LOW", file="a",
                          tags=[" Dev-Dependency ", "dev-dependency", "", "TEST-CODE"])
    assert f.tags == ["dev-dependency", "test-code"]


@pytest.mark.parametrize("conf,tags,expected", [
    ("MEDIUM", ["corroborated"], "HIGH"), ("HIGH", ["corroborated"], "HIGH"),        # clamped at HIGH
    ("LOW", ["taint-confirmed"], "MEDIUM"), (None, ["corroborated"], "HIGH"),
    ("LOW", ["corroborated", "taint-confirmed"], "HIGH"),                              # raises stack
    ("HIGH", ["test-code", "corroborated"], "HIGH"),                                   # a raise cancels a step down
    ("MEDIUM", ["test-code", "unpinned-range", "corroborated"], "LOW"),
    ("HIGH", ["dev-dependency", "corroborated"], "LOW"),                               # a cap always wins
    ("HIGH", ["import-only", "taint-confirmed"], "LOW"),
    ("HIGH", ["transitive-dependency"], "HIGH"),                                       # informational only
    (None, ["transitive-dependency"], None),
])
def test_raise_tags(conf, tags, expected):
    assert adjusted_confidence(conf, tags) == expected

"""Context signals that change how much a finding should be trusted.

Model:  severity   = impact *if the issue is real*
        confidence = how likely it is real **and relevant here**

Parsers and analyzers only attach *tags* (facts about where / how something was found).
``apply_context_adjustments`` is the single place that turns tags into a lower confidence, so
the policy is easy to read, test and change. Nothing is ever deleted: a lowered confidence halves
the finding's weight in the score once it reaches LOW, and the UI / API can filter on it.

    tag               meaning                                              effect on confidence
    ----------------  ---------------------------------------------------  --------------------
    dev-dependency    package only needed for development / build          capped at LOW
    import-only       Bandit "you imported X" rule (no dangerous call)     capped at LOW
    unpinned-range    version guessed from a range (no lockfile)           one step down
    test-code         file lives in tests / fixtures / mocks               one step down
    example-code      file lives in examples / docs / samples / *.example  one step down
    corroborated      two or more different tools reported the same issue  one step up
    taint-confirmed   Semgrep traced attacker input from a source to a sink one step up
    transitive-dependency  informational only (which package pulled it in)   none

Step tags stack and net out (HIGH -> MEDIUM -> LOW; a raise cancels a step down).
"""
from __future__ import annotations

import re
from typing import Iterable, Sequence

from app.normalizer.schema import NormalizedFinding

CONFIDENCE_ORDER = ["LOW", "MEDIUM", "HIGH"]

TAG_INFO: dict[str, str] = {
    "dev-dependency": "Only needed for development or builds, so it rarely reaches production.",
    "import-only": "Flags an import, not a dangerous call. Informational.",
    "unpinned-range": "Version was inferred from a range because no lockfile was found; the installed version may differ.",
    "test-code": "Found in test, fixture or mock code.",
    "example-code": "Found in example, sample or documentation files.",
    "corroborated": "Two or more different analyzers reported this same issue, which raises confidence.",
    "taint-confirmed": "Semgrep traced attacker-controlled input from a source to this sink (see the data flow).",
    "transitive-dependency": "Not a direct dependency: it is pulled in by another package.",
}
KNOWN_TAGS = tuple(TAG_INFO)
CAP_AT_LOW = frozenset({"dev-dependency", "import-only"})
STEP_DOWN = frozenset({"unpinned-range", "test-code", "example-code"})
STEP_UP = frozenset({"corroborated", "taint-confirmed"})

# ------------------------------------------------------------------ path classification
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "test-data",
              "test_data", "mocks", "__mocks__", "e2e", "cypress", "testing"}
_EXAMPLE_DIRS = {"example", "examples", "sample", "samples", "demo", "demos", "docs", "doc", "documentation",
                 "tutorial", "tutorials"}
_TEST_FILE = re.compile(
    r"^(test_.+|.+_(test|spec)\.(py|go|rb|js|ts|java)|.+\.(test|spec)\.(py|js|jsx|ts|tsx|mjs|cjs)|"
    r".+tests?\.(java|kt|cs)|conftest\.py)$"
)
_EXAMPLE_FILE = re.compile(r"^(.+\.(example|sample|dist|template)(\.[^.]+)?|.+\.(md|rst|adoc))$")


def path_context(path: str) -> str | None:
    """'tests/fixtures/a.js' -> 'test-code'; 'docs/setup.md' -> 'example-code'; else None."""
    parts = path.replace("\\", "/").lower().strip("/").split("/")
    *dirs, name = parts
    if set(dirs) & _TEST_DIRS or _TEST_FILE.match(name):
        return "test-code"
    if set(dirs) & _EXAMPLE_DIRS or _EXAMPLE_FILE.match(name):
        return "example-code"
    return None


# ------------------------------------------------------------------ confidence policy
def effective_confidence(value: str | None) -> str:
    """Unknown confidence is treated as MEDIUM (unknown is not the same as low)."""
    v = (value or "").upper()
    return v if v in CONFIDENCE_ORDER else "MEDIUM"


def step(value: str | None, delta: int) -> str:
    """Move confidence by ``delta`` steps (negative = down), clamped to LOW..HIGH."""
    idx = CONFIDENCE_ORDER.index(effective_confidence(value)) + delta
    return CONFIDENCE_ORDER[max(0, min(len(CONFIDENCE_ORDER) - 1, idx))]


def step_down(value: str | None, steps: int = 1) -> str:
    return step(value, -steps)


def adjusted_confidence(confidence: str | None, tags: Iterable[str]) -> str | None:
    """Return the confidence after applying tag rules (unchanged when no rule applies)."""
    tagset = set(tags)
    if tagset & CAP_AT_LOW:
        return "LOW"
    net = len(tagset & STEP_UP) - len(tagset & STEP_DOWN)
    return step(confidence, net) if net else confidence


def apply_context_adjustments(findings: Sequence[NormalizedFinding]) -> None:
    """Tag findings by file location, then lower confidence according to their tags (in place).

    Call exactly once per scan, after the analyzers have attached their own tags.
    """
    for f in findings:
        ctx = path_context(f.file)
        if ctx and ctx not in f.tags:
            f.tags.append(ctx)
        f.confidence = adjusted_confidence(f.confidence, f.tags)

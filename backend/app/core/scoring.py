"""Security score (0-100). Full rationale in docs/scoring.md.

    raw      = sum(weight[severity] * confidence_factor) over all findings
    penalty  = raw / clamp(sqrt(KLOC), 1, 10)      # bigger codebases tolerate more findings
    score    = round(100 - min(100, penalty))
    ceiling  = 79 if any CRITICAL, else 89 if any HIGH   # one RCE can't hide in a big repo
"""
from __future__ import annotations

import math
from typing import Iterable

WEIGHTS = {"CRITICAL": 10.0, "HIGH": 5.0, "MEDIUM": 2.0, "LOW": 0.5, "INFO": 0.0}
LOW_CONFIDENCE_FACTOR = 0.5
MAX_NORMALIZER = 10.0

GRADES = [(90, "A"), (80, "B"), (65, "C"), (50, "D"), (0, "F")]


def compute_score(findings: Iterable[tuple[str, str | None]], total_lines: int) -> int:
    """``findings`` is an iterable of ``(severity, confidence)`` pairs."""
    raw = 0.0
    has_critical = has_high = False
    for severity, confidence in findings:
        sev = (severity or "").upper()
        weight = WEIGHTS.get(sev, 0.0)
        if (confidence or "").upper() == "LOW":
            weight *= LOW_CONFIDENCE_FACTOR
        raw += weight
        has_critical |= sev == "CRITICAL"
        has_high |= sev == "HIGH"

    kloc = max(total_lines, 0) / 1000.0
    normalizer = min(max(math.sqrt(kloc), 1.0), MAX_NORMALIZER)
    score = round(100 - min(100.0, raw / normalizer))
    if has_critical:
        score = min(score, 79)
    elif has_high:
        score = min(score, 89)
    return max(0, min(100, score))


def grade_for(score: int | None) -> str | None:
    if score is None:
        return None
    for threshold, grade in GRADES:
        if score >= threshold:
            return grade
    return "F"

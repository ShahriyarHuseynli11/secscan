"""Merge findings that different tools report for the same issue ("confirmed by 2 tools").

Two findings are *the same issue* when they come from **different tools**, are in the same file,
have overlapping line ranges (+/- ``LINE_SLACK`` line) and the same CWE (or a CWE from the same
family, e.g. hard-coded password CWE-259 / hard-coded credentials CWE-798).

Group handling
* The primary finding is the most severe one (ties: Bandit, then Semgrep, then secrets, since Bandit's
  Python rule ids are the most specific). It keeps its own severity, rule, snippet and remediation.
* The others are listed in ``corroboration`` and their fingerprints in ``merged_fingerprints`` so a
  triage decision (keyed by fingerprint) keeps matching even if one tool is unavailable next time.
* The ``corroborated`` tag raises confidence one step (see ``normalizer/context.py``).
* OSV findings describe packages, not code locations, so they never correlate.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Sequence

from app.normalizer.context import CONFIDENCE_ORDER, effective_confidence
from app.normalizer.schema import NormalizedFinding

LINE_SLACK = 1
CODE_TOOLS = {"bandit", "semgrep", "secrets"}
TOOL_PRIORITY = {"bandit": 0, "semgrep": 1, "secrets": 2}
MAX_BUCKET = 3000  # skip pathological files (thousands of same-CWE findings) rather than go quadratic

# CWEs that describe the same weakness at different levels of abstraction.
_FAMILIES = [
    {"CWE-259", "CWE-798", "CWE-321"},   # hard-coded password / credentials / key
    {"CWE-77", "CWE-78"},                # command injection
    {"CWE-79", "CWE-80"},                # cross-site scripting
    {"CWE-94", "CWE-95"},                # code / eval injection
]
_FAMILY_OF = {cwe: i for i, fam in enumerate(_FAMILIES) for cwe in fam}


def _family(cwe: str) -> str:
    return f"family-{_FAMILY_OF[cwe]}" if cwe in _FAMILY_OF else cwe


def _span(f: NormalizedFinding) -> tuple[int, int]:
    start = f.line or 0
    return start, max(f.end_line or start, start)


def _gap(a: tuple[int, int], b: tuple[int, int]) -> int:
    if a[1] < b[0]:
        return b[0] - a[1]
    if b[1] < a[0]:
        return a[0] - b[1]
    return 0


def _group(findings: Sequence[NormalizedFinding]) -> list[list[int]]:
    """Indices of findings that should be merged (1-per-tool pairwise overlapping clusters).

    Pairs are merged closest-line-first and every cluster holds at most one finding per tool
    whose spans all mutually overlap within ``LINE_SLACK``. This prevents transitive chaining
    across consecutive lines and guarantees no same-tool finding is silently dropped.
    """
    buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, f in enumerate(findings):
        if f.tool.value in CODE_TOOLS and f.cwe and f.line:
            buckets[(f.file, _family(f.cwe))].append(i)

    result: list[list[int]] = []
    for idxs in buckets.values():
        if len(idxs) < 2 or len(idxs) > MAX_BUCKET:
            continue
        idxs.sort(key=lambda i: _span(findings[i]))
        spans = {i: _span(findings[i]) for i in idxs}
        ranks = {i: _primary_rank(findings[i]) for i in idxs}

        pairs: list[tuple[int, int, tuple, int, int]] = []
        for a_pos, a in enumerate(idxs):
            a_span = spans[a]
            a_len = a_span[1] - a_span[0]
            for b in idxs[a_pos + 1:]:
                b_span = spans[b]
                if b_span[0] > a_span[1] + LINE_SLACK:
                    break  # sorted by start line: nothing further can overlap
                if findings[a].tool == findings[b].tool:
                    continue
                gap = _gap(a_span, b_span)
                if gap <= LINE_SLACK:
                    pairs.append((gap, a_len + (b_span[1] - b_span[0]), min(ranks[a], ranks[b]), a, b))

        pairs.sort()
        cluster_of: dict[int, list[int]] = {i: [i] for i in idxs}
        for _, _, _, a, b in pairs:
            ca, cb = cluster_of[a], cluster_of[b]
            if ca is cb:
                continue
            if {findings[i].tool for i in ca} & {findings[j].tool for j in cb}:
                continue
            if any(_gap(spans[i], spans[j]) > LINE_SLACK for i in ca for j in cb):
                continue
            merged = ca + cb
            for member in merged:
                cluster_of[member] = merged

        seen_clusters: set[int] = set()
        for c in cluster_of.values():
            if len(c) >= 2 and id(c) not in seen_clusters:
                seen_clusters.add(id(c))
                result.append(sorted(c))
    return result


def _primary_rank(f: NormalizedFinding) -> tuple:
    conf = CONFIDENCE_ORDER.index(effective_confidence(f.confidence))
    return (-f.severity.rank, TOOL_PRIORITY.get(f.tool.value, 9), -conf, f.rule_id)


def _merge(group: list[NormalizedFinding]) -> NormalizedFinding:
    primary = min(group, key=_primary_rank)
    others = sorted((f for f in group if f is not primary), key=_primary_rank)
    merged = primary.model_copy(deep=True)

    seen: set[tuple[str, str]] = {(primary.tool.value, primary.rule_id)}
    for o in others:
        key = (o.tool.value, o.rule_id)
        if key not in seen:
            seen.add(key)
            merged.corroboration.append({"tool": o.tool.value, "rule_id": o.rule_id, "severity": o.severity.value})
    merged.merged_fingerprints = sorted({o.fingerprint for o in others} - {primary.fingerprint})

    if "corroborated" not in merged.tags:
        merged.tags.append("corroborated")
    if "taint-confirmed" not in merged.tags and any("taint-confirmed" in o.tags for o in others):
        merged.tags.append("taint-confirmed")  # positive signals travel; negative ones (import-only...) do not
    if not merged.trace:
        merged.trace = next((o.trace for o in others if o.trace), [])
    if not merged.cwe:
        merged.cwe = next((o.cwe for o in others if o.cwe), None)
    if not merged.owasp:
        merged.owasp = next((o.owasp for o in others if o.owasp), None)
    for o in others:
        for ref in o.references:
            if ref not in merged.references and len(merged.references) < 5:
                merged.references.append(ref)

    also = ", ".join(f"{c['tool']} ({c['rule_id']})" for c in merged.corroboration)
    if also:
        merged.description = f"{merged.description}\n\nAlso reported by: {also}.".strip()
    return merged


def correlate(findings: Sequence[NormalizedFinding]) -> tuple[list[NormalizedFinding], int]:
    """Return ``(findings_after_merging, number_of_findings_merged_away)`` preserving input order."""
    findings = list(findings)
    groups = _group(findings)
    if not groups:
        return findings, 0
    replaced: dict[int, NormalizedFinding] = {}
    dropped: set[int] = set()
    for g in groups:
        members = [findings[i] for i in g]
        primary = min(members, key=_primary_rank)
        primary_idx = next(i for i in g if findings[i] is primary)
        replaced[primary_idx] = _merge(members)
        dropped.update(i for i in g if i != primary_idx)
    out = [replaced.get(i, f) for i, f in enumerate(findings) if i not in dropped]
    return out, len(dropped)

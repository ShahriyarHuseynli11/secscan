"""Compare two scans of the same repository using finding fingerprints.

A fingerprint ignores line numbers (see ``normalizer.schema.compute_fingerprint``), so code
that merely moved is *unchanged*. Identical findings within one file (same fingerprint) are
told apart by an occurrence index, so removing one of two identical lines shows as one fixed
finding rather than none.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Sequence

from app.db.models import Finding


@dataclass
class Comparison:
    new: list[Finding]
    fixed: list[Finding]
    unchanged: list[Finding]


def occurrence_keys(findings: Sequence[Finding]) -> dict[str, Finding]:
    seen: dict[str, int] = defaultdict(int)
    keyed: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda f: (f.file, f.line or 0, f.id)):
        n = seen[f.fingerprint]
        seen[f.fingerprint] += 1
        keyed[f"{f.fingerprint}#{n}"] = f
    return keyed


def _fingerprints(f: Finding) -> set[str]:
    merged = getattr(f, "merged_fingerprints", None) or []
    return {f.fingerprint, *merged}


def compare_findings(base: Sequence[Finding], target: Sequence[Finding]) -> Comparison:
    """``base`` = older scan, ``target`` = newer scan.

    Matches across ``merged_fingerprints`` (so a finding whose corroborating tool disappeared is
    still *unchanged*) and pairs duplicate fingerprints by closest line number so removing line 10
    of two identical lines reports line 10 as fixed rather than line 50.
    """
    base_list, target_list = list(base), list(target)
    target_by_fp: dict[str, list[int]] = defaultdict(list)
    for ti, tf in enumerate(target_list):
        for fp in _fingerprints(tf):
            target_by_fp[fp].append(ti)

    candidates: list[tuple[int, int, int, int, int, int]] = []
    seen_pairs: set[tuple[int, int]] = set()
    for bi, bf in enumerate(base_list):
        b_line = bf.line or 0
        for fp in _fingerprints(bf):
            for ti in target_by_fp.get(fp, ()):
                if (bi, ti) in seen_pairs:
                    continue
                seen_pairs.add((bi, ti))
                tf = target_list[ti]
                t_line = tf.line or 0
                exact = 0 if bf.fingerprint == tf.fingerprint else 1
                candidates.append((exact, abs(b_line - t_line), b_line, t_line, bi, ti))

    candidates.sort()
    matched_base: set[int] = set()
    matched_target: set[int] = set()
    for _, _, _, _, bi, ti in candidates:
        if bi in matched_base or ti in matched_target:
            continue
        matched_base.add(bi)
        matched_target.add(ti)

    order = lambda f: (-f.severity_rank, f.file, f.line or 0)  # noqa: E731
    return Comparison(
        new=sorted((target_list[i] for i in range(len(target_list)) if i not in matched_target), key=order),
        fixed=sorted((base_list[i] for i in range(len(base_list)) if i not in matched_base), key=order),
        unchanged=sorted((target_list[i] for i in matched_target), key=order),
    )

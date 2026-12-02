"""Server-side scan policy: what the operator wants kept, regardless of what the tools report.

The policy comes **only** from server settings (``SECSCAN_POLICY_*``). It is never read from the
scanned repository, so a malicious repo cannot switch rules off to hide its own findings.

* ``rule_deny`` / ``rule_allow``: ``fnmatch`` patterns over ``"<tool>:<rule_id>"`` (case-insensitive),
  e.g. ``bandit:B101``, ``semgrep:*.audit.*``, ``secrets:high-entropy-string``. Deny wins over allow;
  an empty allow list allows everything.
* ``min_severity`` / ``min_confidence``: findings below the threshold are dropped. Confidence is the
  value *after* context adjustment (test code, dev dependencies, corroboration...).

Nothing is dropped silently: the pipeline records how many findings the policy hid and why, and
stores the policy snapshot on every scan.
"""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Sequence

from app.config import Settings
from app.core.severity import Severity
from app.normalizer.context import CONFIDENCE_ORDER, effective_confidence
from app.normalizer.schema import NormalizedFinding

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def rule_key(f: NormalizedFinding) -> str:
    return f"{f.tool.value}:{f.rule_id}".lower()


@dataclass(frozen=True)
class Policy:
    min_severity: str = "LOW"
    min_confidence: str = "LOW"
    rule_allow: tuple[str, ...] = ()
    rule_deny: tuple[str, ...] = ()
    bandit_ignore_nosec: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "rule_allow", tuple(p.lower() for p in self.rule_allow))
        object.__setattr__(self, "rule_deny", tuple(p.lower() for p in self.rule_deny))

    @classmethod
    def from_settings(cls, s: Settings) -> "Policy":
        return cls(
            min_severity=s.policy_min_severity, min_confidence=s.policy_min_confidence,
            rule_allow=tuple(p.lower() for p in s.policy_rule_allow),
            rule_deny=tuple(p.lower() for p in s.policy_rule_deny),
            bandit_ignore_nosec=s.bandit_ignore_nosec,
        )

    def snapshot(self) -> dict:
        """JSON-safe description stored on each scan (provenance: which policy produced this result)."""
        return {
            "min_severity": self.min_severity, "min_confidence": self.min_confidence,
            "rule_allow": list(self.rule_allow), "rule_deny": list(self.rule_deny),
            "bandit_ignore_nosec": self.bandit_ignore_nosec,
        }

    def filter_rules(self, findings: Sequence[NormalizedFinding]) -> tuple[list[NormalizedFinding], dict[str, int]]:
        """Apply allow / deny lists. Run before correlation so hidden findings can't corroborate others."""
        kept: list[NormalizedFinding] = []
        dropped = {"deny list": 0, "not in allow list": 0}
        for f in findings:
            key = rule_key(f)
            if any(fnmatchcase(key, p) for p in self.rule_deny):
                dropped["deny list"] += 1
            elif self.rule_allow and not any(fnmatchcase(key, p) for p in self.rule_allow):
                dropped["not in allow list"] += 1
            else:
                kept.append(f)
        return kept, {k: v for k, v in dropped.items() if v}

    def filter_levels(self, findings: Sequence[NormalizedFinding]) -> tuple[list[NormalizedFinding], dict[str, int]]:
        """Apply minimum severity / confidence. Run after context adjustment so confidence is final."""
        min_sev = SEVERITY_ORDER.index(self.min_severity)
        min_conf = CONFIDENCE_ORDER.index(self.min_confidence)
        kept: list[NormalizedFinding] = []
        dropped = {f"below min severity {self.min_severity}": 0, f"below min confidence {self.min_confidence}": 0}
        for f in findings:
            sev_idx = SEVERITY_ORDER.index(f.severity.value) if f.severity.value in SEVERITY_ORDER else 0
            if f.severity == Severity.INFO or sev_idx < min_sev:
                dropped[f"below min severity {self.min_severity}"] += 1
            elif CONFIDENCE_ORDER.index(effective_confidence(f.confidence)) < min_conf:
                dropped[f"below min confidence {self.min_confidence}"] += 1
            else:
                kept.append(f)
        return kept, {k: v for k, v in dropped.items() if v}


def describe_dropped(*reasons: dict[str, int]) -> str | None:
    merged: dict[str, int] = {}
    for r in reasons:
        for k, v in r.items():
            merged[k] = merged.get(k, 0) + v
    if not merged:
        return None
    total = sum(merged.values())
    detail = ", ".join(f"{k}: {v}" for k, v in merged.items())
    return f"Server policy hid {total} finding(s) ({detail})."

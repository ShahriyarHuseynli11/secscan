"""The single schema every analyzer's output is normalized into."""
from __future__ import annotations

import hashlib
import re
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.severity import SEVERITY_RANK, Severity  # noqa: F401 - re-exported

MAX_SNIPPET_CHARS = 2000
MAX_TEXT_CHARS = 2000


class Tool(str, Enum):
    BANDIT = "bandit"
    SEMGREP = "semgrep"
    SECRETS = "secrets"
    OSV = "osv"


_CWE_RE = re.compile(r"^(?:cwe[-:\s]*)?(\d{1,5})(?:\b|$)", re.IGNORECASE)


def normalize_cwe(value: str | int | None) -> str | None:
    """'89', 'cwe-89', 'CWE-89: Improper Neutralization...' -> 'CWE-89'; junk -> None."""
    if value is None or isinstance(value, bool):
        return None
    m = _CWE_RE.match(str(value).strip())
    if not m:
        return None
    num = int(m.group(1))
    return f"CWE-{num}" if num > 0 else None


def _normalize_snippet(snippet: str) -> str:
    return " ".join(snippet.split())


def compute_fingerprint(tool: str, rule_id: str, file: str, snippet: str) -> str:
    """Stable identity of a finding across scans.

    Deliberately excludes the line number, so unrelated edits that shift code up or down
    don't make a finding look 'fixed' + 'new' when two scans are compared.
    """
    raw = "\x1f".join([tool, rule_id, file, _normalize_snippet(snippet)])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:32]


class NormalizedFinding(BaseModel):
    """One vulnerability / issue, regardless of which tool found it."""

    id: int | None = None  # assigned by the database
    tool: Tool
    rule_id: str
    severity: Severity
    title: str = ""
    description: str = ""
    cwe: str | None = None
    owasp: str | None = None
    file: str
    line: int | None = Field(default=None, ge=0)
    end_line: int | None = Field(default=None, ge=0)
    code_snippet: str = ""
    snippet_start_line: int | None = Field(default=None, ge=0)  # line number of the first snippet line
    remediation: str = ""
    confidence: str | None = None
    tags: list[str] = Field(default_factory=list)  # context signals, see normalizer/context.py
    # Source -> sink steps for taint findings: [{kind: source|propagation|sink, file, line, code}]
    trace: list[dict] = Field(default_factory=list)
    # Other tools that reported the same issue: [{tool, rule_id, severity}] (see core/correlate.py)
    corroboration: list[dict] = Field(default_factory=list)
    # Fingerprints of findings merged into this one, so triage decisions keep matching
    merged_fingerprints: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    fingerprint: str = ""

    @field_validator("cwe", mode="before")
    @classmethod
    def _cwe(cls, v):
        return normalize_cwe(v)

    @field_validator("file", mode="before")
    @classmethod
    def _file(cls, v):
        v = str(v).replace("\\", "/")
        while v.startswith("./"):
            v = v[2:]
        return v.lstrip("/")

    @field_validator("tags")
    @classmethod
    def _tags(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(t.strip().lower() for t in v if t and t.strip()))  # de-dupe, keep order

    @field_validator("code_snippet")
    @classmethod
    def _snippet(cls, v: str) -> str:
        return v[:MAX_SNIPPET_CHARS]

    @field_validator("title", "description", "remediation")
    @classmethod
    def _text(cls, v: str) -> str:
        return v[:MAX_TEXT_CHARS]

    @model_validator(mode="after")
    def _fingerprint(self):
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                self.tool.value, self.rule_id, self.file, self.code_snippet
            )
        return self

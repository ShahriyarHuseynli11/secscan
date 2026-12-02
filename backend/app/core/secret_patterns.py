"""Secret patterns shared by the secrets detector and by snippet redaction.

Kept free of analyzer/normalizer imports so every parser can redact credentials from the
code snippets and messages it stores (Bandit's B105 message even quotes the password).

Scanned files are attacker-controlled: every regex is bounded and no pattern has nested
unbounded quantifiers.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from app.core.severity import Severity

MAX_LINE_LENGTH = 1000
MAX_REDACT_CHUNK = 2000
REDACT_CHUNK_OVERLAP = 200
DOC_EXTENSIONS = {".md", ".rst", ".txt", ".adoc"}
CONFIG_EXTENSIONS = {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml"}


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    regex: re.Pattern[str]
    severity: Severity
    group: int = 0  # capture group holding the secret value
    reveal: bool = False  # matched text is a public marker (e.g. a PEM header), not secret material


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


PROVIDER_RULES: tuple[SecretRule, ...] = (
    SecretRule("aws-access-key-id", "AWS access key ID",
               _r(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), Severity.HIGH),
    SecretRule("aws-secret-access-key", "AWS secret access key",
               _r(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?[=:]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
               Severity.CRITICAL, group=1),
    SecretRule("github-token", "GitHub token",
               _r(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), Severity.CRITICAL),
    SecretRule("gitlab-token", "GitLab personal access token",
               _r(r"\bglpat-[A-Za-z0-9_\-]{20,50}(?![A-Za-z0-9_\-])"), Severity.CRITICAL),
    SecretRule("slack-token", "Slack token", _r(r"\bxox[abprs]-[A-Za-z0-9-]{10,72}(?![A-Za-z0-9-])"), Severity.HIGH),
    SecretRule("slack-webhook", "Slack webhook URL",
               _r(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,30}"),
               Severity.MEDIUM),
    SecretRule("google-api-key", "Google API key", _r(r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"), Severity.HIGH),
    SecretRule("stripe-live-key", "Stripe live secret key",
               _r(r"\b[sr]k_live_[0-9a-zA-Z]{24,99}\b"), Severity.CRITICAL),
    SecretRule("sendgrid-api-key", "SendGrid API key",
               _r(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"), Severity.HIGH),
    SecretRule("npm-token", "npm access token", _r(r"\bnpm_[A-Za-z0-9]{36}\b"), Severity.HIGH),
    SecretRule("private-key", "Private key block",
               _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
               Severity.CRITICAL, reveal=True),
    SecretRule("jwt", "JSON Web Token",
               _r(r"\beyJ[A-Za-z0-9_\-]{10,500}\.eyJ[A-Za-z0-9_\-]{10,500}\.[A-Za-z0-9_\-]{10,500}"),
               Severity.MEDIUM),
    SecretRule("db-connection-password", "Password in connection string",
               _r(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqps?|mssql)://"
                  r"[^\s:/@'\"]{1,64}:([^\s@/'\"]{3,100})@"),
               Severity.HIGH, group=1),
)
_PEM_HEADER_RE = next(r.regex for r in PROVIDER_RULES if r.rule_id == "private-key")

# Keyword-based generic detection. The keyword scan is linear; the "tail" regex is anchored
# right after the keyword, so there is no quadratic backtracking on hostile input.
_KEYWORD_RE = _r(
    r"(?i)(pass(?:word|wd)?|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|"
    r"access[_\-]?token|token|private[_\-]?key|client[_\-]?secret|credentials?)"
)
_QUOTED_TAIL = _r(r"""[\w.\-]{0,40}["']?\s*(?::=|=>|[:=])\s*["']([^"'\s]{6,200})["']""")
_UNQUOTED_TAIL = _r(r"""[\w.\-]{0,40}\s*[:=]\s*([^\s"'#]{8,200})\s*(?:#.*)?$""")
_PASSWORD_WORDS = ("pass", "pwd", "credential")
_ENTROPY_STRING = _r(r"""["']([A-Za-z0-9+/=_\-]{28,200})["']""")

_PLACEHOLDER = _r(
    r"(?i)change.?me|your[_\-. ]|<[^>]*>|\$\{|\{\{|%\(|%s|example|sample|dummy|placeholder|"
    r"xxxx|\*{4}|todo|fixme|replace.?me|insert.?here|redacted|process\.env|os\.environ|getenv|"
    r"^\$|^%|^@|^\{|^\(|^null$|^none$|^undefined$|^true$|^false$"
)
_NOT_A_SECRET_CONTEXT = _r(r"(?i)sha\d*|integrity|checksum|hash|uuid|guid|etag|data:image|base64,")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


def is_placeholder(value: str) -> bool:
    if _PLACEHOLDER.search(value):
        return True
    return len(set(value)) <= 2  # 'aaaaaaaa', '12121212'


def redact(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "*" * 6
    return value[:4] + "*" * 8


@dataclass
class SecretHit:
    rule_id: str
    title: str
    severity: Severity
    secret: str
    confidence: str
    reveal: bool = False


def scan_line(line: str, suffix: str, is_doc: bool) -> list[SecretHit]:
    hits: list[SecretHit] = []

    # 1) provider-specific formats (high confidence, scanned everywhere, including docs)
    for rule in PROVIDER_RULES:
        seen_vals: set[str] = set()
        for count, m in enumerate(rule.regex.finditer(line)):
            if count >= 5:
                break
            secret = m.group(rule.group)
            if secret in seen_vals:
                continue
            if rule.rule_id == "aws-access-key-id" and secret.endswith("EXAMPLE"):
                continue  # AWS documentation sample key
            if rule.rule_id == "db-connection-password" and is_placeholder(secret):
                continue
            if not rule.reveal and (len(set(secret)) <= 2 or "****" in secret or "xxxx" in secret.lower()):
                continue
            seen_vals.add(secret)
            hits.append(SecretHit(rule.rule_id, rule.title, rule.severity, secret, "HIGH", rule.reveal))
    if any(not h.reveal for h in hits) or is_doc:
        return hits  # don't pile generic findings on top of a specific non-header one

    # 2) keyword = "value" assignments
    for count, km in enumerate(_KEYWORD_RE.finditer(line)):
        if count >= 5:
            break
        tm = _QUOTED_TAIL.match(line, km.end())
        if not tm and suffix in CONFIG_EXTENSIONS:
            tm = _UNQUOTED_TAIL.match(line, km.end())
        if not tm:
            continue
        value = tm.group(1)
        if is_placeholder(value) or value.startswith(("http://", "https://", "/", "./")) or "{" in value:
            continue
        keyword = km.group(1).lower()
        entropy = shannon_entropy(value)
        if keyword.startswith(_PASSWORD_WORDS):
            sev = Severity.HIGH if entropy >= 3.0 else Severity.MEDIUM
            hits.append(SecretHit("hardcoded-password", "Hard-coded password", sev, value, "MEDIUM"))
        elif len(value) >= 12 and entropy >= 3.5:
            hits.append(SecretHit("hardcoded-secret", "Hard-coded secret or API key", Severity.HIGH, value, "MEDIUM"))
        else:
            continue
        return hits

    # 3) generic high-entropy strings (low confidence)
    if _NOT_A_SECRET_CONTEXT.search(line):
        return hits
    for m in _ENTROPY_STRING.finditer(line):
        value = m.group(1)
        if (
            shannon_entropy(value) >= 4.5
            and any(c.isdigit() for c in value)
            and any(c.islower() for c in value)
            and any(c.isupper() for c in value)
            and not is_placeholder(value)
        ):
            hits.append(SecretHit("high-entropy-string", "High-entropy string", Severity.LOW, value, "LOW"))
            break
    return hits


# ------------------------------------------------------------------------- redaction
_QUOTED_LITERAL = re.compile(r"""(["'])([^"'\n]{4,200})\1""")


def redact_quoted_literals(text: str) -> str:
    """Mask every quoted string literal (for tools that say 'this literal is a password')."""
    def repl(m: re.Match[str]) -> str:
        inner = m.group(2)
        return m.group(0) if "****" in inner else f"{m.group(1)}{redact(inner)}{m.group(1)}"
    return _QUOTED_LITERAL.sub(repl, text)


def redact_pem_line(line: str) -> str:
    """Keep a PEM header readable, but mask any key material placed on the same line after it."""
    m = _PEM_HEADER_RE.search(line)
    if not m:
        return line
    tail = line[m.end():]
    if tail.strip():
        return line[:m.end()] + " [redacted]"
    return line


def _redact_segment(segment: str, suffix: str, *, include_entropy: bool) -> str:
    if len(segment) < 8:
        return segment
    for _ in range(5):  # a line can hold several secrets; stop when nothing new matches
        hits = [h for h in scan_line(segment, suffix, False)
                if not h.reveal and (include_entropy or h.rule_id != "high-entropy-string")]
        if not hits:
            break
        changed = False
        for hit in hits:
            if hit.secret and hit.secret in segment:
                segment = segment.replace(hit.secret, redact(hit.secret))
                changed = True
        if not changed:
            break
    return segment


def redact_text(text: str, suffix: str = "", *, include_entropy: bool = False) -> str:
    """Replace any secret found in ``text`` (line by line) with a short masked prefix."""
    if not text:
        return text
    out: list[str] = []
    for line in text.split("\n"):
        line = redact_pem_line(line)
        if len(line) <= MAX_REDACT_CHUNK:
            line = _redact_segment(line, suffix, include_entropy=include_entropy)
        else:
            # Redact long lines in overlapping bounded windows so secrets past 1000 chars never leak.
            step = MAX_REDACT_CHUNK - REDACT_CHUNK_OVERLAP
            pos = 0
            while pos < len(line):
                end = min(len(line), pos + MAX_REDACT_CHUNK)
                seg = line[pos:end]
                red = _redact_segment(seg, suffix, include_entropy=include_entropy)
                if red != seg:
                    line = line[:pos] + red + line[end:]
                    end = pos + len(red)
                if end >= len(line):
                    break
                pos += step
        out.append(line)
    return "\n".join(out)

"""Strict validation of user-supplied repository URLs.

Only ``https://github.com/<owner>/<repo>`` is accepted. The URL is *parsed*, and the
clone URL is *rebuilt* from the validated owner/repo parts, so the raw user string
never reaches ``git``. This blocks SSRF (other hosts, IPs, ports, userinfo tricks),
non-HTTPS schemes (file://, ssh://, git://), and option injection (``--upload-pack=...``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_URL_LENGTH = 200

# GitHub usernames/orgs: 1-39 chars, alphanumeric or hyphens, no leading/trailing hyphen.
_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?"
# Repo names: letters, digits, '.', '_', '-' (up to 100). A leading '-' is rejected so the
# value can never look like a CLI option; '.' and '..' are rejected separately below.
_REPO = r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}"

_URL_RE = re.compile(rf"https://github\.com/(?P<owner>{_OWNER})/(?P<repo>{_REPO})/?")


class InvalidRepoURL(ValueError):
    """Raised when a URL is not an acceptable public GitHub repository URL."""


@dataclass(frozen=True)
class ParsedRepo:
    owner: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def key(self) -> str:
        """Case-insensitive identity (GitHub treats owner/repo case-insensitively)."""
        return self.full_name.lower()

    @property
    def html_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.name}"

    @property
    def clone_url(self) -> str:
        return f"{self.html_url}.git"


def parse_github_url(raw: str) -> ParsedRepo:
    """Validate ``raw`` and return the parsed owner/repo, or raise ``InvalidRepoURL``."""
    if not isinstance(raw, str):
        raise InvalidRepoURL("URL must be a string.")

    url = raw.strip()
    if not url:
        raise InvalidRepoURL("URL is empty.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidRepoURL("URL is too long.")
    if not url.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise InvalidRepoURL("URL contains whitespace, control or non-ASCII characters.")

    # fullmatch (not match/$) so a trailing newline or extra path can never slip through.
    m = _URL_RE.fullmatch(url)
    if not m:
        raise InvalidRepoURL(
            "Only public repositories of the form https://github.com/<owner>/<repo> are supported."
        )

    owner, repo = m.group("owner"), m.group("repo")
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not repo or repo in {".", ".."}:
        raise InvalidRepoURL("Invalid repository name.")

    return ParsedRepo(owner=owner, name=repo)

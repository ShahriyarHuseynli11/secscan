"""Extension-based language detection and a safe repository file walker.

``iter_repo_files`` is the single place that decides which files are looked at. It never
follows symlinks, skips vendored/build directories and minified bundles, and enforces a
file-count cap so a hostile repo cannot make the scanner walk forever.
"""
from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "Python", ".pyw": "Python",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala",
    ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#",
    ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++",
    ".rs": "Rust", ".swift": "Swift", ".m": "Objective-C",
    ".sh": "Shell", ".bash": "Shell",
    ".html": "HTML", ".htm": "HTML", ".ejs": "HTML", ".erb": "Ruby",
    ".yml": "YAML", ".yaml": "YAML", ".json": "JSON",
    ".tf": "Terraform", ".sql": "SQL",
}
FILENAME_LANGUAGES = {"dockerfile": "Dockerfile"}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "venv", ".venv",
    "env", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target",
    ".idea", ".vscode", ".next", ".nuxt", "coverage", "site-packages",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".bundle.js", ".chunk.js")
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".pdf", ".zip", ".gz", ".tar",
    ".tgz", ".jar", ".war", ".class", ".exe", ".dll", ".so", ".dylib", ".bin", ".woff",
    ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".mov", ".pyc", ".lock", ".sum",
}
# Lock files contain long base64 integrity hashes that look like secrets.
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock",
             "composer.lock", "gemfile.lock", "go.sum", "npm-shrinkwrap.json"}


@dataclass
class LanguageStats:
    files_scanned: int = 0
    total_lines: int = 0
    languages: dict[str, int] = field(default_factory=dict)  # language -> file count
    truncated: bool = False  # True if the file cap was hit

    @property
    def kloc(self) -> float:
        return self.total_lines / 1000.0

    def has(self, language: str) -> bool:
        return language in self.languages


def language_of(path: Path | str) -> str | None:
    name = os.path.basename(str(path)).lower()
    if name in FILENAME_LANGUAGES:
        return FILENAME_LANGUAGES[name]
    return EXTENSION_LANGUAGES.get(os.path.splitext(name)[1])


def iter_repo_files(root: Path, max_files: int = 20_000) -> Iterator[Path]:
    """Yield regular files under ``root`` (absolute paths), skipping noise and symlinks."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for name in sorted(filenames):
            low = name.lower()
            if low.endswith(SKIP_SUFFIXES):
                continue
            full = Path(dirpath) / name
            if full.is_symlink() or not full.is_file():
                continue
            yield full
            count += 1
            if count >= max_files:
                return


def is_scannable_text(path: Path) -> bool:
    low = path.name.lower()
    return low not in LOCKFILES and path.suffix.lower() not in BINARY_EXTENSIONS


def _count_lines(path: Path, max_bytes: int = 2_000_000) -> int:
    try:
        if path.stat().st_size > max_bytes:
            return 0
        with open(path, "rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def detect_languages(root: Path, max_files: int = 20_000) -> LanguageStats:
    """Count source files and lines per language (the 'total files scanned' number)."""
    counts: Counter[str] = Counter()
    stats = LanguageStats()
    seen = 0
    for path in iter_repo_files(root, max_files=max_files + 1):
        if seen >= max_files:
            stats.truncated = True
            break
        seen += 1
        lang = language_of(path)
        if lang is None or not is_scannable_text(path):
            continue
        counts[lang] += 1
        stats.files_scanned += 1
        if lang not in {"JSON", "YAML"}:  # data files don't count towards KLOC
            stats.total_lines += _count_lines(path)
    stats.languages = dict(counts.most_common())
    return stats

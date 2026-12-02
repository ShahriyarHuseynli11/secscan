"""Safe extraction of code snippets and path normalisation for analyzer output."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

MAX_READ_BYTES = 2_000_000


@dataclass
class Snippet:
    text: str = ""            # flagged lines plus a little surrounding context
    start_line: int | None = None
    matched: str = ""         # only the flagged lines (used for stable fingerprints)


def _escapes_root(rel: str) -> bool:
    return rel in {".", ".."} or rel.startswith(f"..{os.sep}") or rel.startswith("../")


def relativize(path: str, root: Path) -> str:
    """Turn an analyzer-reported path into a POSIX path relative to the repo root."""
    root_s = os.path.realpath(root) if Path(root).exists() else os.path.normpath(str(root))
    if os.path.isabs(path):
        p = os.path.realpath(path) if Path(path).exists() else os.path.normpath(path)
        try:
            rel = os.path.relpath(p, root_s)
        except ValueError:  # Windows cross-drive path (e.g. D:\... vs C:\...)
            rel = os.path.basename(path)
    else:
        rel = os.path.normpath(path)
    if _escapes_root(rel):  # outside the repo: never leak host paths
        rel = os.path.basename(path)
    return rel.replace(os.sep, "/")


def safe_file(root: Path, rel_file: str) -> Path | None:
    """Resolve ``rel_file`` under ``root``; return None if it escapes the root or is a symlink."""
    try:
        candidate = Path(root) / rel_file
        if candidate.is_symlink():
            return None
        real_root = Path(os.path.realpath(root))
        real = Path(os.path.realpath(candidate))
        real.relative_to(real_root)  # raises ValueError if outside
        return real if real.is_file() else None
    except (ValueError, OSError):
        return None


def read_snippet(
    root: Path,
    rel_file: str,
    start: int | None,
    end: int | None = None,
    *,
    context: int = 2,
    max_lines: int = 30,
    cache: dict[str, list[str] | None] | None = None,
) -> Snippet:
    if not start or start < 1:
        return Snippet()
    lines: list[str] | None
    if cache is not None and rel_file in cache:
        lines = cache[rel_file]
    else:
        lines = None
        path = safe_file(root, rel_file)
        if path is not None:
            try:
                if path.stat().st_size <= MAX_READ_BYTES:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = None
        if cache is not None:
            cache[rel_file] = lines
    if not lines or start > len(lines):
        return Snippet()
    end = max(end or start, start)
    flagged_end = min(end, start + max_lines - 1, len(lines))
    lo = max(1, start - context)
    hi = min(len(lines), flagged_end + context)
    return Snippet(
        text="\n".join(lines[lo - 1:hi]),
        start_line=lo,
        matched="\n".join(lines[start - 1:flagged_end]),
    )

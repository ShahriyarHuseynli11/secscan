"""Bandit (Python) analyzer. Bandit parses source with ``ast``; it never executes it."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from app.analyzers.base import (
    AnalysisContext, Analyzer, AnalyzerError, AnalyzerOutput, AnalyzerSkipped, resolve_binary, run_tool,
)
from app.normalizer.parsers import parse_bandit

EXCLUDE_DIRS = (
    "node_modules", "venv", ".venv", "env", "vendor", "site-packages",
    "tests", "test", "dist", "build", ".tox",
)
OK_EXIT_CODES = (0, 1)


def _escape_glob(text: str) -> str:
    return re.sub(r"([*?\[])", r"[\1]", text)


def _scoped_excludes(root: Path) -> str:
    """Scope excludes under ``root`` so temp/work dir ancestors (e.g. /tmp/test/...) never exclude the repo."""
    escaped_root = _escape_glob(str(root))
    patterns: list[str] = []
    for name in EXCLUDE_DIRS:
        patterns.append(str(root / name))
        patterns.append(f"{escaped_root}{os.sep}*{os.sep}{name}{os.sep}*")
    return ",".join(patterns)


def _sanitize_error(text: str, root: Path) -> str:
    cleaned = " ".join(text.split())
    for prefix in (str(root), str(root.parent)):
        if prefix:
            cleaned = cleaned.replace(prefix, "<repo>")
    return cleaned[:200]


class BanditAnalyzer(Analyzer):
    name = "bandit"

    def analyze(self, ctx: AnalysisContext) -> AnalyzerOutput:
        if not ctx.languages.has("Python"):
            raise AnalyzerSkipped("No Python files detected.")

        exe = resolve_binary(ctx.settings.bandit_binary)
        with tempfile.TemporaryDirectory(prefix="secscan-bandit-cfg-", dir=ctx.settings.work_dir) as cfg_dir:
            # Explicit empty --ini prevents a repo-committed .bandit file from disabling rules.
            ini_path = Path(cfg_dir) / "empty.ini"
            ini_path.write_text("[bandit]\n", encoding="utf-8")
            cmd = [
                exe, "-r", str(ctx.root),
                "-f", "json", "-q",
                "--ini", str(ini_path),
                "-x", _scoped_excludes(ctx.root),
            ]
            if ctx.settings.bandit_ignore_nosec:
                cmd.append("--ignore-nosec")  # audit view: don't let '# nosec' hide findings
            rc, stdout, stderr = run_tool(
                cmd, timeout=ctx.settings.analyzer_timeout_seconds, work_dir=ctx.settings.work_dir,
            )

        # Bandit exits 0 (clean) or 1 (findings); anything else without valid dict JSON is a failure.
        try:
            data = json.loads(stdout.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            data = None
        if rc not in OK_EXIT_CODES or not isinstance(data, dict):
            detail = _sanitize_error(stderr, ctx.root)
            raise AnalyzerError(f"Bandit failed (exit {rc}): {detail or 'no details available'}") from None

        findings = parse_bandit(data, ctx.root)
        errors = data.get("errors") or []
        note = f"{len(errors)} Python file(s) could not be parsed." if errors else None
        return AnalyzerOutput(findings, note)

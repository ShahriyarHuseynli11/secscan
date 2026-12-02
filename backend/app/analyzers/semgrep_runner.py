"""Semgrep analyzer (multi-language). Rules come from ``settings.semgrep_configs``
(default: p/security-audit and p/owasp-top-ten). Semgrep is purely static.

Failure handling matters here: Semgrep can exit non-zero (bad config, unreachable rule
registry) while still printing syntactically valid JSON with ``"results": []``. That must
never be reported as "scan succeeded, 0 findings", so the exit code is checked first.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.analyzers.base import (
    AnalysisContext, Analyzer, AnalyzerError, AnalyzerOutput, AnalyzerSkipped, resolve_binary, run_tool,
)
from app.normalizer.parsers import parse_semgrep

_NETWORK_HINTS = ("max retries exceeded", "name or service not known", "failed to resolve",
                  "connection refused", "connectionerror", "could not resolve", "timed out",
                  "failed to download", "ssl error", "ssl:", "certificate verify failed",
                  "sslcertverificationerror")

EXCLUDES = ["node_modules", "vendor", "venv", ".venv", "dist", "build", "*.min.js", "*.map", "tests", "test"]
OK_EXIT_CODES = (0, 1)  # 0 = clean/findings; 1 = findings when --error is used


def _try_json(raw: bytes) -> dict | None:
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def _failure_message(rc: int, data: dict | None, stderr: str, root: Path | None = None) -> str:
    low = stderr.lower()
    if any(h in low for h in _NETWORK_HINTS):
        return "Semgrep could not download its rulesets (is semgrep.dev reachable from the server?)."
    reasons = [str(e.get("message", "")) for e in (data or {}).get("errors", []) or []
               if str(e.get("level", "")).lower() == "error"]
    detail = "; ".join(r for r in reasons[:2] if r) or " ".join(stderr.split())[-200:]
    if root is not None:
        for prefix in (str(root), str(root.parent)):
            if prefix:
                detail = detail.replace(prefix, "<repo>")
    return f"Semgrep failed (exit {rc}): {detail or 'no details available'}"[:400]


class SemgrepAnalyzer(Analyzer):
    name = "semgrep"

    def analyze(self, ctx: AnalysisContext) -> AnalyzerOutput:
        if ctx.languages.files_scanned == 0:
            raise AnalyzerSkipped("No source files detected.")

        exe = resolve_binary(ctx.settings.semgrep_binary)
        cmd = [
            exe, "scan", "--json",           # no --quiet: stderr must explain failures
            "--dataflow-traces",              # source -> sink steps for taint-mode rules
            "--disable-nosem",                # audit view: repo '# nosemgrep' comments cannot hide findings
            "--metrics=off", "--disable-version-check",
            "--timeout", "30",                 # per rule per file
            "--max-target-bytes", "1000000",
            "--max-memory", "2048",
            "--jobs", "2",
        ]
        for pattern in EXCLUDES:
            cmd += ["--exclude", pattern]
        for config in ctx.settings.semgrep_configs:
            cmd += ["--config", config]
        cmd.append(str(ctx.root))

        rc, stdout, stderr = run_tool(
            cmd,
            timeout=ctx.settings.analyzer_timeout_seconds,
            env_extra={"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
            work_dir=ctx.settings.work_dir,
        )
        data = _try_json(stdout)

        if rc not in OK_EXIT_CODES or data is None:
            raise AnalyzerError(_failure_message(rc, data, stderr, ctx.root))

        findings = parse_semgrep(data, ctx.root)
        errors = [e for e in data.get("errors", []) or [] if str(e.get("level", "")).lower() == "error"]
        note = f"{len(errors)} file(s) could not be fully analyzed." if errors else None
        return AnalyzerOutput(findings, note)

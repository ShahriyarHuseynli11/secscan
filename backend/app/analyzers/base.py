"""Analyzer interface, result container and the hardened subprocess runner.

Every external tool is run with:
* an argument list (``shell=False``),
* a scrubbed environment (no inherited tokens/credentials) and a throw-away ``HOME``,
* a working directory that is *not* the scanned repository,
* a wall-clock timeout that kills the whole process group, and an output-size cap.
Analysis is static only: the scanned repository's code is never imported or executed.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from app.config import Settings
from app.core.cloner import _force_rmtree, _kill_group, _popen_group_kwargs
from app.core.language_detect import LanguageStats
from app.normalizer.schema import NormalizedFinding

log = logging.getLogger(__name__)

MAX_TOOL_OUTPUT_BYTES = 200 * 1024 * 1024
MAX_TOOL_STDERR_BYTES = 10 * 1024 * 1024
POLL_INTERVAL = 0.2
# Variables forwarded to tools so proxies / custom CA bundles keep working.
_PASSTHROUGH_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
                    "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE")
_WINDOWS_ENV = ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR")


class AnalyzerError(Exception):
    """The analyzer failed. ``str(e)`` is stored on the scan and shown in the UI."""


class AnalyzerSkipped(Exception):
    """The analyzer is not applicable to this repository (not an error)."""


@dataclass
class AnalysisContext:
    root: Path
    languages: LanguageStats
    settings: Settings


@dataclass
class AnalyzerOutput:
    findings: list[NormalizedFinding]
    message: str | None = None  # non-fatal note, e.g. "3 files could not be parsed"


@dataclass
class AnalyzerResult:
    tool: str
    status: str  # "ok" | "skipped" | "error"
    findings: list[NormalizedFinding] = field(default_factory=list)
    message: str | None = None
    duration_seconds: float = 0.0


class Analyzer(ABC):
    name: str

    @abstractmethod
    def analyze(self, ctx: AnalysisContext) -> AnalyzerOutput:
        """Run the analysis. Raise ``AnalyzerSkipped`` or ``AnalyzerError`` as appropriate."""


def run_analyzer(analyzer: Analyzer, ctx: AnalysisContext) -> AnalyzerResult:
    """Run one analyzer, converting any failure into a result so one tool can't sink a scan."""
    started = time.monotonic()
    try:
        out = analyzer.analyze(ctx)
        return AnalyzerResult(analyzer.name, "ok", out.findings, out.message, time.monotonic() - started)
    except AnalyzerSkipped as exc:
        return AnalyzerResult(analyzer.name, "skipped", [], str(exc), time.monotonic() - started)
    except AnalyzerError as exc:
        return AnalyzerResult(analyzer.name, "error", [], str(exc), time.monotonic() - started)
    except Exception as exc:  # noqa: BLE001 - last-resort guard
        log.exception("Analyzer %s crashed", analyzer.name)
        return AnalyzerResult(analyzer.name, "error", [], f"Unexpected error: {type(exc).__name__}",
                              time.monotonic() - started)


def resolve_binary(name: str) -> str:
    """Find an executable: prefer the one next to this Python (venv), then PATH."""
    found = shutil.which(name, path=str(Path(sys.executable).parent))
    if found:
        return found
    found = shutil.which(name)
    if found:
        return found
    raise AnalyzerError(f"'{name}' is not installed on the server.")


def tool_env(home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "/usr/bin:/bin")]),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for key in _PASSTHROUGH_ENV:
        if key in os.environ:
            env[key] = os.environ[key]
    if os.name == "nt":
        for key in _WINDOWS_ENV:
            if key in os.environ:
                env[key] = os.environ[key]
        env["USERPROFILE"] = str(home)
        env["TEMP"] = str(home)
        env["TMP"] = str(home)
        env["APPDATA"] = str(home)
        env["LOCALAPPDATA"] = str(home)
    env.update(extra or {})
    return env


def _read_stderr_head_tail(err_path: Path) -> str:
    size = err_path.stat().st_size
    if size <= 3000:
        return err_path.read_bytes().decode("utf-8", "replace")
    with open(err_path, "rb") as fh:
        head = fh.read(1500)
        fh.seek(max(0, size - 1500))
        tail = fh.read(1500)
    return (head + b"\n...\n" + tail).decode("utf-8", "replace")


def run_tool(
    cmd: list[str],
    *,
    timeout: float,
    env_extra: dict[str, str] | None = None,
    work_dir: str | None = None,
) -> tuple[int, bytes, str]:
    """Run ``cmd`` and return ``(returncode, stdout_bytes, stderr_tail)``.

    stdout is spooled to a temp file (JSON reports can be large) and capped while running.
    """
    tmp_path = Path(tempfile.mkdtemp(prefix="secscan-tool-", dir=work_dir))
    try:
        home = tmp_path / "home"
        home.mkdir()
        out_path, err_path = tmp_path / "stdout", tmp_path / "stderr"
        deadline = time.monotonic() + timeout
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            proc = subprocess.Popen(  # noqa: S603 - argument list, shell=False
                cmd,
                cwd=str(tmp_path),  # never the scanned repo
                env=tool_env(home, env_extra),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                shell=False,
                **_popen_group_kwargs(),
            )
            try:
                while True:
                    try:
                        rc = proc.wait(timeout=POLL_INTERVAL)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    if time.monotonic() > deadline:
                        _kill_group(proc)
                        raise AnalyzerError(f"{Path(cmd[0]).name} timed out after {int(timeout)}s.") from None
                    if out_path.stat().st_size > MAX_TOOL_OUTPUT_BYTES or err_path.stat().st_size > MAX_TOOL_STDERR_BYTES:
                        _kill_group(proc)
                        raise AnalyzerError(f"{Path(cmd[0]).name} produced too much output.") from None
            finally:
                if proc.poll() is None:
                    _kill_group(proc)

        if out_path.stat().st_size > MAX_TOOL_OUTPUT_BYTES:
            raise AnalyzerError(f"{Path(cmd[0]).name} produced too much output.")
        stdout = out_path.read_bytes()
        stderr_tail = _read_stderr_head_tail(err_path)
    finally:
        _force_rmtree(tmp_path)
    return rc, stdout, stderr_tail

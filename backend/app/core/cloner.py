"""Safe, resource-limited shallow cloning of public GitHub repositories.

Safety properties:
* ``subprocess`` is always called with an argument list (never ``shell=True``).
* The clone URL is rebuilt from validated parts (see ``url_validator``) and follows a ``--``
  separator so it can never be parsed as an option.
* Hooks are disabled, only HTTPS is allowed, submodules are not fetched, and symlinks are
  checked out as plain files (``core.symlinks=false``) so a malicious repo cannot point an
  analyzer at files outside the clone.
* A hard wall-clock timeout and a disk-size / file-count watchdog kill the whole git process group.
* The temp directory is always deleted, even on failure. Nothing from the repo is executed.
"""
from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from app.config import Settings, get_settings
from app.core.url_validator import ParsedRepo

POLL_INTERVAL = 0.2
MAX_CLONE_FILES = 100_000
MAX_STDERR_READ_BYTES = 65_536
_PASSTHROUGH_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
                    "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE")
_WINDOWS_ENV = ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR")
# Analyzer config/ignore files in an untrusted repo must never override server-side scan policy.
_UNTRUSTED_CONFIG_FILES = frozenset({".bandit", ".semgrepignore"})


class CloneError(Exception):
    """Base class for clone failures. ``str(e)`` is safe to show to end users."""


class CloneTimeout(CloneError):
    pass


class CloneTooLarge(CloneError):
    pass


class RepoNotFound(CloneError):
    pass


@dataclass
class CloneResult:
    path: Path
    commit_sha: str | None
    branch: str | None
    size_bytes: int


def _force_rmtree(path: Path) -> None:
    """Delete ``path`` even when read-only files exist (e.g. Windows ``.git`` packfiles)."""
    def _onexc(func, p, _exc):  # noqa: ANN001
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    if path.exists() or path.is_symlink():
        try:
            shutil.rmtree(path, onexc=_onexc)
        except OSError:
            shutil.rmtree(path, ignore_errors=True)


def build_clone_command(git_binary: str, repo: ParsedRepo, dest: Path) -> list[str]:
    return [
        git_binary,
        "-c", "core.hooksPath=/dev/null",      # never run hooks
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",   # HTTPS only
        "-c", "core.symlinks=false",           # symlinks become inert text files
        "-c", "core.fsmonitor=false",
        "-c", "credential.helper=",
        "-c", "filter.lfs.smudge=",            # no Git LFS downloads
        "-c", "filter.lfs.process=",
        "-c", "filter.lfs.required=false",
        "clone",
        "--depth", "1",
        "--no-tags",
        "--single-branch",
        "--no-recurse-submodules",
        "--quiet",
        "--",                                  # end of options: URL can't be an option
        repo.clone_url,
        str(dest),
    ]


def safe_env(home: Path) -> dict[str, str]:
    """Minimal environment: no inherited credentials, no prompts, no user/system git config."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "" if os.name == "nt" else "/bin/true",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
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
    return env


def dir_size(path: Path, stop_after: int | None = None, max_files: int | None = None) -> int:
    """Total size in bytes of regular files under ``path`` (symlinks not followed).

    Stops early once ``stop_after`` bytes or ``max_files`` entries is exceeded so huge or
    high-inode trees don't stall the watchdog.
    """
    total = 0
    seen_files = 0
    stack = [str(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            seen_files += 1
                            total += entry.stat(follow_symlinks=False).st_size
                            if max_files is not None and seen_files > max_files:
                                return (stop_after + 1) if stop_after is not None else total
                    except OSError:
                        continue
        except OSError:
            continue
        if stop_after is not None and total > stop_after:
            return total
    return total


def _kill_group(proc: subprocess.Popen) -> None:
    if os.name == "nt":
        try:
            subprocess.run(  # noqa: S603
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:  # pragma: no cover
        pass


def _popen_group_kwargs() -> dict:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def run_with_limits(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    watch_dir: Path,
    timeout: float,
    max_bytes: int,
    stderr_path: Path,
) -> int:
    """Run ``cmd`` enforcing a wall-clock timeout and a disk-usage cap on ``watch_dir``."""
    deadline = time.monotonic() + timeout
    with open(stderr_path, "wb") as err:
        proc = subprocess.Popen(  # noqa: S603 - argument list, shell=False
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=err,
            shell=False,
            **_popen_group_kwargs(),
        )
        try:
            while True:
                try:
                    return proc.wait(timeout=POLL_INTERVAL)
                except subprocess.TimeoutExpired:
                    pass
                if time.monotonic() > deadline:
                    _kill_group(proc)
                    raise CloneTimeout(f"Cloning exceeded the {int(timeout)}s time limit.")
                if dir_size(watch_dir, stop_after=max_bytes, max_files=MAX_CLONE_FILES) > max_bytes:
                    _kill_group(proc)
                    raise CloneTooLarge(
                        f"Repository exceeds the {max_bytes // (1024 * 1024)} MB size limit."
                    )
        finally:
            if proc.poll() is None:
                _kill_group(proc)


def _friendly_git_error(stderr_text: str, strip_paths: tuple[str, ...] = ()) -> CloneError:
    low = stderr_text.lower()
    if any(s in low for s in ("not found", "could not read username", "authentication failed",
                               "terminal prompts disabled", "repository access blocked")):
        return RepoNotFound(
            "Repository not found, or it is private. Only public repositories are supported."
        )
    cleaned = " ".join(stderr_text.split())
    for p in strip_paths:
        if p:
            cleaned = cleaned.replace(p, "<repo>")
    cleaned = cleaned[:200]
    return CloneError(f"git clone failed: {cleaned or 'unknown error'}")


def _git_output(settings: Settings, repo_dir: Path, home: Path, *args: str) -> str | None:
    cmd = [settings.git_binary, "-c", "core.fsmonitor=false", "-C", str(repo_dir), *args]
    try:
        out = subprocess.run(  # noqa: S603
            cmd, env=safe_env(home), capture_output=True, text=True, timeout=10,
            stdin=subprocess.DEVNULL, shell=False, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip() or None


def _strip_untrusted_artifacts(repo_dir: Path) -> None:
    """Remove ``.git``, symlinks, and repo-supplied analyzer ignore/config overrides."""
    _force_rmtree(repo_dir / ".git")
    for root, dirs, files in os.walk(repo_dir, followlinks=False):
        for name in list(dirs) + files:
            p = Path(root) / name
            if p.is_symlink():
                try:
                    p.unlink()
                except OSError:
                    pass
                if name in dirs:
                    dirs.remove(name)
            elif name in _UNTRUSTED_CONFIG_FILES and p.is_file():
                try:
                    p.unlink()
                except OSError:
                    pass


@contextmanager
def cloned_repo(repo: ParsedRepo, settings: Settings | None = None) -> Iterator[CloneResult]:
    """Shallow-clone ``repo`` into a temp dir; always clean up on exit."""
    settings = settings or get_settings()
    tmp = Path(tempfile.mkdtemp(prefix="secscan-", dir=settings.work_dir))
    try:
        dest = tmp / "repo"
        home = tmp / "home"
        home.mkdir()
        stderr_path = tmp / "git.stderr"

        rc = run_with_limits(
            build_clone_command(settings.git_binary, repo, dest),
            cwd=tmp,
            env=safe_env(home),
            watch_dir=dest,
            timeout=settings.clone_timeout_seconds,
            max_bytes=settings.clone_max_bytes,
            stderr_path=stderr_path,
        )
        if rc != 0:
            with open(stderr_path, "rb") as fh:
                stderr_text = fh.read(MAX_STDERR_READ_BYTES).decode("utf-8", errors="replace")
            raise _friendly_git_error(stderr_text, (str(dest), str(tmp)))

        commit = _git_output(settings, dest, home, "rev-parse", "HEAD")
        branch = _git_output(settings, dest, home, "symbolic-ref", "--short", "HEAD")
        _strip_untrusted_artifacts(dest)
        size = dir_size(dest, stop_after=settings.clone_max_bytes, max_files=MAX_CLONE_FILES)
        if size > settings.clone_max_bytes:
            raise CloneTooLarge(
                f"Repository exceeds the {settings.clone_max_bytes // (1024 * 1024)} MB size limit."
            )
        yield CloneResult(path=dest, commit_sha=commit, branch=branch, size_bytes=size)
    finally:
        _force_rmtree(tmp)

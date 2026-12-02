import os
import sys
from pathlib import Path

import pytest

from app.config import Settings
from app.core import cloner
from app.core.cloner import (
    CloneTimeout,
    CloneTooLarge,
    build_clone_command,
    dir_size,
    run_with_limits,
    safe_env,
)
from app.core.url_validator import ParsedRepo

REPO = ParsedRepo("OWASP", "NodeGoat")


def test_clone_command_is_argument_list_with_hardening():
    cmd = build_clone_command("git", REPO, Path("/tmp/x/repo"))
    assert isinstance(cmd, list) and all(isinstance(a, str) for a in cmd)
    assert cmd[0] == "git"
    for flag in ("--depth", "--no-tags", "--single-branch", "--no-recurse-submodules"):
        assert flag in cmd
    assert cmd[cmd.index("--depth") + 1] == "1"
    assert "core.hooksPath=/dev/null" in cmd
    assert "core.symlinks=false" in cmd
    assert "protocol.allow=never" in cmd and "protocol.https.allow=always" in cmd
    # URL and destination come after the '--' end-of-options marker
    sep = cmd.index("--")
    assert cmd[sep + 1] == "https://github.com/OWASP/NodeGoat.git"
    assert cmd[sep + 2] == str(Path("/tmp/x/repo"))


def test_safe_env_has_no_inherited_secrets(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    env = safe_env(Path("/tmp/home"))
    assert "GITHUB_TOKEN" not in env and "AWS_SECRET_ACCESS_KEY" not in env
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["HOME"] == str(Path("/tmp/home"))


def test_dir_size_ignores_symlinks(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"x" * 100)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_bytes(b"y" * 50)
    os.symlink(tmp_path / "a.txt", tmp_path / "link.txt")
    assert dir_size(tmp_path) == 150


def test_timeout_kills_process(tmp_path):
    with pytest.raises(CloneTimeout):
        run_with_limits(
            [sys.executable, "-c", "import time; time.sleep(30)"], cwd=tmp_path, env=safe_env(tmp_path),
            watch_dir=tmp_path / "none", timeout=0.6, max_bytes=10**9,
            stderr_path=tmp_path / "err",
        )


def test_size_limit_kills_process(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    script = (
        "import time,pathlib\n"
        f"p=pathlib.Path(r'{watch}')\n"
        "for i in range(500):\n"
        "    (p/f'f{i}').write_bytes(b'x'*100000)\n"
        "    time.sleep(0.02)\n"
    )
    with pytest.raises(CloneTooLarge):
        run_with_limits(
            [sys.executable, "-c", script], cwd=tmp_path, env=safe_env(tmp_path),
            watch_dir=watch, timeout=30, max_bytes=500_000, stderr_path=tmp_path / "err",
        )


def test_normal_command_returns_exit_code(tmp_path):
    rc = run_with_limits(
        [sys.executable, "-c", "raise SystemExit(3)"], cwd=tmp_path,
        env=safe_env(tmp_path), watch_dir=tmp_path, timeout=10,
        max_bytes=10**9, stderr_path=tmp_path / "err",
    )
    assert rc == 3


def test_failed_clone_maps_to_friendly_error_and_cleans_up(tmp_path, monkeypatch):
    """Simulate git failing with 'repository not found'; temp dir must be removed."""
    created = []

    def fake_cmd(git_binary, repo, dest):
        created.append(dest.parent)
        return [sys.executable, "-c",
                "import sys; sys.stderr.write(\"fatal: repository 'x' not found\"); sys.exit(128)"]

    monkeypatch.setattr(cloner, "build_clone_command", fake_cmd)
    settings = Settings(work_dir=str(tmp_path), clone_timeout_seconds=10)
    with pytest.raises(cloner.RepoNotFound):
        with cloner.cloned_repo(REPO, settings):
            pass  # pragma: no cover
    assert created and not created[0].exists()


def test_successful_clone_strips_git_dir_symlinks_and_cleans_up(tmp_path, monkeypatch):
    seen = {}

    def fake_cmd(git_binary, repo, dest):
        script = (
            "import os,pathlib,sys\n"
            f"d=pathlib.Path(r'{dest}')\n"
            "(d/'.git').mkdir(parents=True)\n"
            "(d/'.git'/'config').write_text('x')\n"
            "(d/'app.py').write_text('print(1)')\n"
            "os.symlink('/etc/passwd', d/'evil')\n"
        )
        return [sys.executable, "-c", script]

    monkeypatch.setattr(cloner, "build_clone_command", fake_cmd)
    settings = Settings(work_dir=str(tmp_path), clone_timeout_seconds=10)
    with cloner.cloned_repo(REPO, settings) as result:
        seen["path"] = result.path
        names = {p.name for p in result.path.iterdir()}
        assert names == {"app.py"}  # .git and symlink removed
        assert result.size_bytes == len("print(1)")
    assert not seen["path"].exists()
    assert list(tmp_path.iterdir()) == []  # temp dir fully removed


def test_too_large_after_clone(tmp_path, monkeypatch):
    def fake_cmd(git_binary, repo, dest):
        return [sys.executable, "-c",
                f"import pathlib; d=pathlib.Path(r'{dest}'); d.mkdir(); (d/'big').write_bytes(b'x'*5000)"]

    monkeypatch.setattr(cloner, "build_clone_command", fake_cmd)
    settings = Settings(work_dir=str(tmp_path), clone_timeout_seconds=10, clone_max_bytes=1000)
    with pytest.raises(CloneTooLarge):
        with cloner.cloned_repo(REPO, settings):
            pass  # pragma: no cover
    assert list(tmp_path.iterdir()) == []

"""Integration tests that run the real Bandit / Semgrep binaries (Semgrep uses local rules,
so no network is needed) plus failure-isolation behaviour."""
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from app.analyzers import default_analyzers
from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.base import (
    AnalysisContext, Analyzer, AnalyzerError, AnalyzerOutput, AnalyzerSkipped, resolve_binary,
    run_analyzer, run_tool, tool_env,
)
from app.analyzers.secrets_detector import SecretsAnalyzer
from app.analyzers.semgrep_runner import SemgrepAnalyzer
from app.config import Settings
from app.core.language_detect import detect_languages
from app.normalizer.schema import Severity

LOCAL_RULES = str((Path(__file__).parent / "fixtures" / "semgrep_local_rules.yml").resolve())


def has_binary(name):
    try:
        resolve_binary(name)
        return True
    except AnalyzerError:
        return False


def ctx_for(root, **kw):
    return AnalysisContext(root=root, languages=detect_languages(root), settings=Settings(**kw))


needs_bandit = pytest.mark.skipif(not has_binary("bandit"), reason="bandit not installed")
needs_semgrep = pytest.mark.skipif(not has_binary("semgrep"), reason="semgrep not installed")


@needs_bandit
def test_real_bandit_run(sample_repo):
    res = run_analyzer(BanditAnalyzer(), ctx_for(sample_repo))
    assert res.status == "ok", res.message
    rules = {f.rule_id for f in res.findings}
    assert {"B602", "B608", "B324", "B501", "B506", "B201", "B105"} <= rules
    assert all(not f.file.startswith("/") for f in res.findings)
    assert any(f.severity is Severity.CRITICAL for f in res.findings)


@needs_bandit
def test_bandit_skipped_without_python(tmp_path):
    (tmp_path / "a.js").write_text("var x = 1;")
    res = run_analyzer(BanditAnalyzer(), ctx_for(tmp_path))
    assert res.status == "skipped" and "No Python" in res.message


@needs_bandit
def test_bandit_ignores_nosec_and_excluded_dirs(tmp_path):
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.call('ls', shell=True)  # nosec\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("assert True\n")
    res = run_analyzer(BanditAnalyzer(), ctx_for(tmp_path))
    files = {f.file for f in res.findings}
    assert files == {"a.py"}                               # tests/ excluded
    assert any(f.rule_id == "B602" for f in res.findings)  # '# nosec' did not hide it


@needs_semgrep
def test_real_semgrep_run_with_local_rules(sample_repo):
    res = run_analyzer(SemgrepAnalyzer(), ctx_for(sample_repo, semgrep_configs=[LOCAL_RULES],
                                                  analyzer_timeout_seconds=180))
    assert res.status == "ok", res.message
    assert len(res.findings) == 3
    assert {f.file for f in res.findings} == {"app.py", "server.js"}
    assert max(f.severity.rank for f in res.findings) == Severity.CRITICAL.rank


@needs_semgrep
def test_semgrep_bad_config_is_reported_not_raised(sample_repo):
    res = run_analyzer(SemgrepAnalyzer(), ctx_for(sample_repo, semgrep_configs=["/nonexistent/rules.yml"],
                                                  analyzer_timeout_seconds=120))
    assert res.status == "error" and res.message and res.findings == []


def test_semgrep_skipped_for_empty_repo(tmp_path):
    res = run_analyzer(SemgrepAnalyzer(), ctx_for(tmp_path))
    assert res.status == "skipped"


def test_secrets_analyzer_on_sample_repo(sample_repo):
    res = run_analyzer(SecretsAnalyzer(), ctx_for(sample_repo))
    assert res.status == "ok"
    assert sorted(f.file for f in res.findings) == ["app.py", "server.js"]
    assert all("Sup3rS3cretPassw0rd!" not in f.code_snippet for f in res.findings)


def test_failure_isolation():
    class Crashes(Analyzer):
        name = "crashy"
        def analyze(self, ctx):
            raise RuntimeError("boom with /secret/path")

    class Fails(Analyzer):
        name = "fails"
        def analyze(self, ctx):
            raise AnalyzerError("clean message")

    class Skips(Analyzer):
        name = "skips"
        def analyze(self, ctx):
            raise AnalyzerSkipped("n/a")

    class Fine(Analyzer):
        name = "fine"
        def analyze(self, ctx):
            return AnalyzerOutput([], "note")

    ctx = ctx_for(Path("/nonexistent-root"))
    r = [run_analyzer(a, ctx) for a in (Crashes(), Fails(), Skips(), Fine())]
    assert [x.status for x in r] == ["error", "error", "skipped", "ok"]
    assert r[0].message == "Unexpected error: RuntimeError"      # internal details/paths not leaked
    assert r[1].message == "clean message"


def test_run_tool_timeout_and_env_scrubbing(monkeypatch):
    with pytest.raises(AnalyzerError, match="timed out"):
        run_tool([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.5)

    monkeypatch.setenv("GITHUB_TOKEN", "should-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.local:3128")
    rc, out, _ = run_tool([sys.executable, "-c", "import os,json;print(json.dumps(dict(os.environ)))"], timeout=20)
    import json
    env = json.loads(out)
    assert rc == 0 and "GITHUB_TOKEN" not in env
    assert env["HTTPS_PROXY"] == "http://proxy.local:3128"   # proxy settings are forwarded
    assert env["HOME"] != str(Path.home())                    # throw-away HOME


def test_run_tool_does_not_run_in_repo_dir(tmp_path):
    rc, out, _ = run_tool([sys.executable, "-c", "import os;print(os.getcwd())"], timeout=20)
    assert rc == 0 and Path(out.decode().strip()).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())


def test_default_analyzers_registry():
    assert [a.name for a in default_analyzers()] == ["bandit", "semgrep", "secrets", "osv"]


# ------------------------------------------------- Semgrep must never fail silently
def _semgrep_ctx(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    return ctx_for(tmp_path)


def test_semgrep_nonzero_exit_with_valid_json_is_an_error(tmp_path, monkeypatch):
    """Real behaviour: invalid config -> exit 7 + JSON with results=[] and an error entry."""
    import json
    from app.analyzers import semgrep_runner
    payload = json.dumps({"results": [], "errors": [
        {"level": "error", "message": "invalid configuration file found (1 configs were invalid)"}]}).encode()
    monkeypatch.setattr(semgrep_runner, "resolve_binary", lambda n: "semgrep")
    monkeypatch.setattr(semgrep_runner, "run_tool", lambda cmd, **kw: (7, payload, ""))
    res = run_analyzer(SemgrepAnalyzer(), _semgrep_ctx(tmp_path))
    assert res.status == "error" and "invalid configuration" in res.message and "exit 7" in res.message


def test_semgrep_unreachable_registry_gives_friendly_error(tmp_path, monkeypatch):
    from app.analyzers import semgrep_runner
    stderr = "HTTPSConnectionPool(host='semgrep.dev', port=443): Max retries exceeded ... Name or service not known"
    monkeypatch.setattr(semgrep_runner, "resolve_binary", lambda n: "semgrep")
    monkeypatch.setattr(semgrep_runner, "run_tool", lambda cmd, **kw: (2, b"", stderr))
    res = run_analyzer(SemgrepAnalyzer(), _semgrep_ctx(tmp_path))
    assert res.status == "error" and "semgrep.dev reachable" in res.message


def test_semgrep_exit_zero_with_empty_results_is_ok(tmp_path, monkeypatch):
    from app.analyzers import semgrep_runner
    monkeypatch.setattr(semgrep_runner, "resolve_binary", lambda n: "semgrep")
    monkeypatch.setattr(semgrep_runner, "run_tool", lambda cmd, **kw: (0, b'{"results": [], "errors": []}', ""))
    res = run_analyzer(SemgrepAnalyzer(), _semgrep_ctx(tmp_path))
    assert res.status == "ok" and res.findings == []


def test_semgrep_command_has_no_shell_and_pins_both_rulesets(tmp_path, monkeypatch):
    from app.analyzers import semgrep_runner
    captured = {}
    monkeypatch.setattr(semgrep_runner, "resolve_binary", lambda n: "/usr/bin/semgrep")
    monkeypatch.setattr(semgrep_runner, "run_tool",
                        lambda cmd, **kw: captured.update(cmd=cmd, kw=kw) or (0, b'{"results": []}', ""))
    run_analyzer(SemgrepAnalyzer(), _semgrep_ctx(tmp_path))
    cmd = captured["cmd"]
    assert isinstance(cmd, list) and "--metrics=off" in cmd
    configs = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--config"]
    assert configs == ["p/security-audit", "p/owasp-top-ten"]
    assert cmd[-1] == str(tmp_path)


# ------------------------------------------------- real Semgrep taint trace through the analyzer
TAINT_RULES = str((Path(__file__).parent / "fixtures" / "semgrep_taint_rules.yml").resolve())


def _semgrep_version() -> tuple[int, int]:
    try:
        rc, out, _ = run_tool([resolve_binary("semgrep"), "--version"], timeout=15)
        if rc == 0:
            parts = out.decode("utf-8", "replace").strip().split(".")
            return int(parts[0]), int(parts[1])
    except Exception:  # noqa: BLE001
        pass
    return (0, 0)


@needs_semgrep
def test_real_semgrep_taint_trace(taint_repo):
    res = run_analyzer(SemgrepAnalyzer(), ctx_for(taint_repo, semgrep_configs=[TAINT_RULES], analyzer_timeout_seconds=180))
    assert res.status == "ok", res.message
    (f,) = res.findings                                   # the constant eval("1 + 1") is correctly not reported
    assert f.line == 7
    # Semgrep OSS >=1.100 omits dataflow_trace without login (requirements.txt pins <1.80 for Docker/Linux).
    if f.trace or _semgrep_version() < (1, 100):
        assert f.tags == ["taint-confirmed"]
        assert [s["kind"] for s in f.trace] == ["source", "propagation", "propagation", "sink"]
        assert f.trace[0]["code"] == "req.query.expr" and f.trace[-1]["code"] == "eval(cleaned)"

"""Regression tests covering security, concurrency, analyzer, normalizer, export, and CLI fixes."""
from __future__ import annotations

import io
import json
import sys
import urllib.error
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.base import AnalysisContext, Analyzer, AnalyzerError, AnalyzerOutput, resolve_binary, run_analyzer
from app.analyzers.dependency_scan import (
    clean_npm_version, collect_dependencies, parse_package_json, parse_package_lock, parse_requirements,
)
from app.analyzers.secrets_detector import SecretsAnalyzer, scan_text
from app.analyzers.semgrep_runner import SemgrepAnalyzer
from app.auth import service
from app.config import Settings, get_settings
from app.core import cloner
from app.core.compare import compare_findings
from app.core.correlate import correlate
from app.core.language_detect import detect_languages
from app.core.pipeline import run_scan
from app.core.secret_patterns import redact_text
from app.core.url_validator import parse_github_url
from app.db import crud
from app.db.models import Finding, Repository, Scan, TriageDecision, utcnow
from app.db.session import get_sessionmaker, session_scope
from app.main import create_app
from app.normalizer.parsers import (
    MAX_TRACE_STEPS, fixed_version, parse_bandit, parse_dataflow_trace, parse_semgrep,
)
from app.normalizer.schema import NormalizedFinding, Severity, Tool, normalize_cwe
from app.normalizer.snippets import relativize
from app.reports.csv_export import csv_safe
from app.reports.pdf_export import build_pdf
from app.api.schemas import FindingOut, scan_to_out
from tests.conftest import CSRF, api_settings, login


def _has_bandit() -> bool:
    try:
        resolve_binary("bandit")
        return True
    except AnalyzerError:
        return False


# ------------------------------------------------------------------ 1. Security & policy bypasses
@pytest.mark.skipif(not _has_bandit(), reason="bandit not installed")
def test_bandit_ignores_repo_dot_bandit_file(tmp_path):
    (tmp_path / ".bandit").write_text("[bandit]\nskips: B602,B404\n")
    (tmp_path / "app.py").write_text("import subprocess\nsubprocess.call('ls', shell=True)\n")
    ctx = AnalysisContext(root=tmp_path, languages=detect_languages(tmp_path), settings=Settings())
    res = run_analyzer(BanditAnalyzer(), ctx)
    assert res.status == "ok", res.message
    assert {"B602", "B404"} <= {f.rule_id for f in res.findings}


@pytest.mark.skipif(not _has_bandit(), reason="bandit not installed")
def test_bandit_scoped_excludes_do_not_skip_repo_under_test_dir(tmp_path):
    repo = tmp_path / "test" / "repo"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("import subprocess\nsubprocess.call('ls', shell=True)\n")
    (repo / "tests").mkdir()
    (repo / "tests" / "t1.py").write_text("assert True\n")
    (repo / "pkg" / "tests").mkdir(parents=True)
    (repo / "pkg" / "tests" / "t2.py").write_text("assert True\n")
    ctx = AnalysisContext(root=repo, languages=detect_languages(repo), settings=Settings())
    res = run_analyzer(BanditAnalyzer(), ctx)
    assert res.status == "ok", res.message
    assert {f.file for f in res.findings} == {"app.py"}


def test_cloner_strips_untrusted_analyzer_configs(tmp_path):
    (tmp_path / ".bandit").write_text("[bandit]\nskips: B602\n")
    (tmp_path / ".semgrepignore").write_text("*\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / ".semgrepignore").write_text("*.js\n")
    (tmp_path / "sub" / "app.js").write_text("eval(x)\n")
    cloner._strip_untrusted_artifacts(tmp_path)
    assert not (tmp_path / ".bandit").exists()
    assert not (tmp_path / ".semgrepignore").exists()
    assert not (tmp_path / "sub" / ".semgrepignore").exists()
    assert (tmp_path / "sub" / "app.js").exists()


def test_semgrep_command_passes_disable_nosem(tmp_path, monkeypatch):
    from app.analyzers import semgrep_runner
    captured = {}
    (tmp_path / "a.py").write_text("x = 1\n")
    monkeypatch.setattr(semgrep_runner, "resolve_binary", lambda n: "semgrep")
    monkeypatch.setattr(semgrep_runner, "run_tool", lambda cmd, **kw: captured.update(cmd=cmd) or (0, b'{"results": []}', ""))
    ctx = AnalysisContext(root=tmp_path, languages=detect_languages(tmp_path), settings=Settings())
    run_analyzer(SemgrepAnalyzer(), ctx)
    assert "--disable-nosem" in captured["cmd"]


def test_cloner_sanitizes_host_paths_from_errors():
    err = cloner._friendly_git_error("fatal: could not read /tmp/secscan-abc/repo/foo", ("/tmp/secscan-abc/repo", "/tmp/secscan-abc"))
    assert "/tmp/secscan-abc" not in str(err)


# ------------------------------------------------------------------ 2. Secret redaction & patterns
def test_multi_secret_line_redacts_every_secret():
    gh = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    stripe = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    line = f'GH="{gh}" STRIPE="{stripe}"\n'
    found = scan_text(line, "cfg.py", ".py")
    assert len(found) == 2
    for f in found:
        assert gh not in f.code_snippet and stripe not in f.code_snippet
        assert gh not in f.description and stripe not in f.description


def test_single_line_pem_key_redacts_key_material():
    secret_body = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7SecretKeyData"
    line = f"-----BEGIN PRIVATE KEY-----{secret_body}-----END PRIVATE KEY-----\n"
    found = scan_text(line, "key.pem", ".pem")
    assert [f.rule_id for f in found] == ["private-key"]
    assert secret_body not in found[0].code_snippet
    assert "-----BEGIN PRIVATE KEY-----" in found[0].code_snippet


def test_long_line_secrets_are_redacted():
    gh = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    long_line = ("a" * 1200) + f' token="{gh}" ' + ("b" * 300)
    redacted = redact_text(long_line)
    assert gh not in redacted and "ghp_****" in redacted


def test_unquoted_config_secret_and_semgrep_autofix_redacted(tmp_path):
    secret = "Sup3rS3cretPassw0rd!"
    (tmp_path / ".env").write_text(f"DB_PASSWORD={secret}\n")
    raw = {"results": [{
        "check_id": "env.secret", "path": str(tmp_path / ".env"),
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {
            "message": f"Found DB_PASSWORD={secret}",
            "severity": "ERROR",
            "lines": f"DB_PASSWORD={secret}",
            "fix": f'DB_PASSWORD="{secret}"',
            "metadata": {},
        },
    }]}
    f = parse_semgrep(raw, tmp_path)[0]
    assert secret not in f.code_snippet
    assert secret not in f.description
    assert secret not in f.remediation


def test_provider_tokens_ending_in_non_word_chars_detected():
    aws_sec_slash = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYQWERTY012/"
    google_dash = "AI" + "za" + "SyA-1234567890abcdefghijklmnopqrst-"
    slack_dash = "xox" + "b-" + "123456789012-abcdefghijklmno-"
    assert "aws-secret-access-key" in [f.rule_id for f in scan_text(f'aws_secret_key = "{aws_sec_slash}"', "a.py", ".py")]
    assert "google-api-key" in [f.rule_id for f in scan_text(f'k = "{google_dash}"', "a.py", ".py")]
    assert "slack-token" in [f.rule_id for f in scan_text(f's = "{slack_dash}"', "a.py", ".py")]


# ------------------------------------------------------------------ 3. Auth, tokens & CLI manage.py
def test_password_change_and_disable_revoke_api_tokens(mem_db):
    with session_scope() as db:
        u = service.create_user(db, "alice", "alice-password-1", "analyst")
        _, raw1 = service.create_api_token(db, u, "ci-1")
        service.set_password(db, "alice", "alice-password-2")
        assert service.lookup_api_token(db, raw1) is None

        _, raw2 = service.create_api_token(db, u, "ci-2")
        service.set_disabled(db, "alice", True)
        service.set_disabled(db, "alice", False)  # re-enabling must NOT revive old tokens
        assert service.lookup_api_token(db, raw2) is None


def test_api_token_expiry_and_cli_crlf_and_token_commands(monkeypatch, tmp_path, capsys):
    from app import manage
    monkeypatch.setenv("SECSCAN_DATABASE_URL", f"sqlite:///{tmp_path}/manage.db")
    get_settings.cache_clear()

    def run(*argv, stdin=""):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        return manage.main(list(argv))

    # Windows CRLF password input must strip '\r\n'
    assert run("create-user", "--username", "bob", "--role", "analyst", "--password-stdin", stdin="bob-password-123\r\n") == 0
    with session_scope() as db:
        u = service.get_user(db, "bob")
        assert service.authenticate(db, "bob", "bob-password-123", Settings()) is not None
        _, raw_live = service.create_api_token(db, u, "live-tok", expires_at=utcnow() + timedelta(days=10))
        _, raw_exp = service.create_api_token(db, u, "exp-tok", expires_at=utcnow() - timedelta(seconds=1))
        assert service.lookup_api_token(db, raw_live) is not None
        assert service.lookup_api_token(db, raw_exp) is None

    assert run("list-tokens", "--username", "bob") == 0
    out = capsys.readouterr().out
    assert "live-tok" in out and "exp-tok" not in out
    assert run("revoke-tokens", "--username", "bob") == 0
    assert "revoked 1" in capsys.readouterr().out
    with session_scope() as db:
        assert service.lookup_api_token(db, raw_live) is None


# ------------------------------------------------------------------ 4. Triage, queue, DB & SPA
def test_revoking_merged_finding_from_single_tool_scan_revokes_entire_group(mem_db):
    with session_scope() as db:
        repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/org/app"))
        s1 = crud.create_scan(db, repo)
        f_merged = NormalizedFinding(
            tool=Tool.BANDIT, rule_id="B602", severity=Severity.CRITICAL, file="app.py", line=10,
            code_snippet="subprocess.call(x, shell=True)", fingerprint="fp_bandit_1111111111111111111111",
            merged_fingerprints=["fp_semgrep_222222222222222222222"],
            corroboration=[{"tool": "semgrep", "rule_id": "sg.shell", "severity": "CRITICAL"}],
            tags=["corroborated"],
        )
        crud.save_results(db, s1.id, [f_merged], files_scanned=1, total_lines=50, size_bytes=100,
                          languages={"Python": 1}, analyzer_results=[], score=79)

        # Scan 2 only had Bandit (no Semgrep -> no merged_fingerprints)
        s2 = crud.create_scan(db, repo)
        f_single = NormalizedFinding(
            tool=Tool.BANDIT, rule_id="B602", severity=Severity.CRITICAL, file="app.py", line=10,
            code_snippet="subprocess.call(x, shell=True)", fingerprint="fp_bandit_1111111111111111111111",
        )
        crud.save_results(db, s2.id, [f_single], files_scanned=1, total_lines=50, size_bytes=100,
                          languages={"Python": 1}, analyzer_results=[], score=79)

        # Triage on Scan 1 (records both fp_bandit and fp_semgrep under one group_key)
        f1_row = crud.all_findings(db, s1.id)[0]
        crud.set_triage(db, crud.get_scan(db, s1.id), f1_row, status="false_positive",
                        reason="Verified safe constant argument.", username="analyst")
        assert crud.get_scan(db, s1.id).suppressed_count == 1
        assert crud.get_scan(db, s2.id).suppressed_count == 1

        # Revoke from Scan 2 (only has fp_bandit): must also revoke fp_semgrep in the same group
        f2_row = crud.all_findings(db, s2.id)[0]
        crud.revoke_triage(db, crud.get_scan(db, s2.id), f2_row, username="analyst")
        assert crud.get_scan(db, s1.id).suppressed_count == 0
        assert crud.get_scan(db, s2.id).suppressed_count == 0
        assert crud.list_triage(db, repo.id) == []


def test_queue_full_does_not_create_orphaned_repository(monkeypatch, idle_client):
    monkeypatch.setenv("SECSCAN_MAX_QUEUED_SCANS", "1")
    get_settings.cache_clear()
    assert idle_client.post("/api/scans", json={"url": "https://github.com/a/one"}).status_code == 202
    assert idle_client.post("/api/scans", json={"url": "https://github.com/a/two"}).status_code == 503
    repos = idle_client.get("/api/repositories").json()
    assert [r["full_name"] for r in repos] == ["a/one"]


def test_repositories_endpoint_refreshes_expired_triage(mem_db):
    with session_scope() as db:
        repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/exp"))
        scan = crud.create_scan(db, repo)
        f = NormalizedFinding(tool=Tool.BANDIT, rule_id="B602", severity=Severity.CRITICAL, file="a.py", line=1, code_snippet="x")
        crud.save_results(db, scan.id, [f], files_scanned=1, total_lines=100, size_bytes=100,
                          languages={"Python": 1}, analyzer_results=[], score=79)
        f_row = crud.all_findings(db, scan.id)[0]
        crud.set_triage(db, crud.get_scan(db, scan.id), f_row, status="accepted_risk",
                        reason="Temporary acceptance for testing.", username="analyst",
                        expires_at=utcnow() + timedelta(days=1))
        assert crud.list_repositories(db)[0]["latest_score"] == 100
        # Expire the decision
        db.execute(update(TriageDecision).values(expires_at=utcnow() - timedelta(minutes=5)))
        db.execute(update(Scan).values(triage_computed_at=utcnow() - timedelta(minutes=10)))
        db.commit()
        assert crud.list_repositories(db)[0]["latest_score"] == 79


def test_all_external_analyzers_failing_with_zero_secrets_marks_scan_failed(mem_db, tmp_path, fake_clone):
    (tmp_path / "app.py").write_text("print('clean')\n")

    class BrokenBandit(Analyzer):
        name = "bandit"
        def analyze(self, ctx):
            raise AnalyzerError("bandit missing")

    class BrokenSemgrep(Analyzer):
        name = "semgrep"
        def analyze(self, ctx):
            raise AnalyzerError("semgrep unreachable")

    db = get_sessionmaker()()
    repo = parse_github_url("https://github.com/a/clean")
    scan = crud.create_scan(db, crud.get_or_create_repository(db, repo))
    run_scan(scan.id, repo, settings=Settings(database_url="sqlite:///:memory:"),
             clone_fn=fake_clone(tmp_path), analyzers=[BrokenBandit(), BrokenSemgrep(), SecretsAnalyzer()])
    db.expire_all()
    got = crud.get_scan(db, scan.id)
    assert got.status == "failed" and got.score is None
    db.close()


def test_spa_blocks_bare_api_and_null_byte(tmp_path):
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<html>SPA</html>")
    with TestClient(create_app(api_settings(frontend_dist=str(dist)))) as c:
        assert c.get("/api").status_code == 404
        assert c.get("/%00").status_code == 404


# ------------------------------------------------------------------ 5. Correlate, compare, parsers, OSV, exports, CLI
def test_correlate_does_not_chain_adjacent_lines_or_drop_same_tool_findings():
    def f(tool, rule, line):
        return NormalizedFinding(tool=tool, rule_id=rule, severity=Severity.HIGH, file="a.py",
                                 line=line, end_line=line, cwe="CWE-798", code_snippet=f"{tool}-{line}")
    items = [f(Tool.BANDIT, "B105", 10), f(Tool.SECRETS, "hardcoded-password", 10),
             f(Tool.BANDIT, "B105", 11), f(Tool.SECRETS, "hardcoded-password", 11)]
    out, merged = correlate(items)
    assert merged == 2 and len(out) == 2
    assert sorted(x.line for x in out) == [10, 11]


def test_compare_matches_merged_fingerprints_and_closest_duplicate_line():
    # Merged fingerprint continuity across scans
    base_single = [Finding(id=1, scan_id=1, tool="semgrep", rule_id="sg", severity="HIGH", severity_rank=3,
                           file="a.py", line=10, fingerprint="fp_sg")]
    target_merged = [Finding(id=2, scan_id=2, tool="bandit", rule_id="B602", severity="HIGH", severity_rank=3,
                             file="a.py", line=10, fingerprint="fp_b", merged_fingerprints=["fp_sg"])]
    c = compare_findings(base_single, target_merged)
    assert len(c.unchanged) == 1 and not c.new and not c.fixed

    # Removing line 10 of two identical findings at lines 10 and 50 reports line 10 as fixed
    base_dups = [
        Finding(id=1, scan_id=1, tool="bandit", rule_id="B1", severity="HIGH", severity_rank=3, file="a.py", line=10, fingerprint="dup"),
        Finding(id=2, scan_id=1, tool="bandit", rule_id="B1", severity="HIGH", severity_rank=3, file="a.py", line=50, fingerprint="dup"),
    ]
    target_rem = [
        Finding(id=3, scan_id=2, tool="bandit", rule_id="B1", severity="HIGH", severity_rank=3, file="a.py", line=50, fingerprint="dup"),
    ]
    c2 = compare_findings(base_dups, target_rem)
    assert [f.line for f in c2.fixed] == [10]
    assert [f.line for f in c2.unchanged] == [50]


def test_semgrep_null_confidence_null_message_and_long_trace_and_clicall(tmp_path):
    raw = {"results": [{
        "check_id": "r.one", "path": str(tmp_path / "a.js"),
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {"message": None, "severity": "WARNING", "lines": "eval(x)", "metadata": {"confidence": None}},
    }]}
    (f,) = parse_semgrep(raw, tmp_path)
    assert f.confidence is None and f.description == ""

    # Long trace must preserve sink at the end
    loc = lambda n: {"path": str(tmp_path / "a.js"), "start": {"line": n}}  # noqa: E731
    trace = {
        "taint_source": ["CliLoc", [loc(1), "req.body"]],
        "intermediate_vars": [{"location": loc(i), "content": f"v{i}"} for i in range(2, 40)],
        "taint_sink": ["CliLoc", [loc(99), "eval(v)"]],
    }
    steps = parse_dataflow_trace(trace, tmp_path)
    assert len(steps) == MAX_TRACE_STEPS
    assert steps[0]["kind"] == "source" and steps[-1]["kind"] == "sink" and steps[-1]["line"] == 99

    # CliCall nested node support
    clicall_trace = {
        "taint_source": ["CliCall", [["CliLoc", [loc(2), "getInput()"]], [], ["CliLoc", [loc(1), "req.query"]]]],
        "intermediate_vars": [],
        "taint_sink": ["CliCall", [["CliLoc", [loc(5), "run(x)"]], [], ["CliLoc", [loc(6), "eval(x)"]]]],
    }
    call_steps = parse_dataflow_trace(clicall_trace, tmp_path)
    assert call_steps[0]["kind"] == "source" and call_steps[-1]["kind"] == "sink"


def test_normalize_cwe_and_relativize_edge_cases(tmp_path):
    assert normalize_cwe("junk123") is None
    assert normalize_cwe("CWE-0") is None
    assert normalize_cwe(0) is None
    assert normalize_cwe("CWE-79") == "CWE-79"
    assert relativize("..hidden/app.py", tmp_path) == "..hidden/app.py"


def test_dependency_scan_and_fixed_version_edge_cases(tmp_path):
    # PEP 503 matching, GIT range ignored, pre-release ordering, no downgrade
    vuln = {"affected": [{"package": {"name": "ruamel.yaml", "ecosystem": "PyPI"}, "ranges": [
        {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "9f8234a1b2c3d4e5f6"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}, {"fixed": "2.0.0"}]},
    ]}]}
    assert fixed_version(vuln, "ruamel-yaml", "PyPI", "1.2.3-rc1") == "1.2.3"
    assert fixed_version(vuln, "ruamel-yaml", "PyPI", "3.0.0") is None  # no downgrade

    assert clean_npm_version("<2.0.0") is None
    assert clean_npm_version(">=1.2 <2.0.0") is None
    assert parse_requirements("django==4.2.*\nflask==2.0.0\n", "requirements.txt")[0].name == "flask"
    assert len(parse_requirements("django==4.2.*\n", "requirements.txt")) == 0

    # package.json line lookup skips "scripts"
    pkg_text = '{\n  "scripts": {\n    "jest": "jest --ci"\n  },\n  "devDependencies": {\n    "jest": "^29.0.0"\n  }\n}\n'
    (dep,) = parse_package_json(pkg_text, "package.json")
    assert dep.line == 6

    # lockfile v3 skips workspace entries and respects aliased package name
    lock = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"my-lodash": "npm:lodash@4.17.15"}},
        "packages/web": {"version": "1.0.0"},
        "node_modules/my-lodash": {"name": "lodash", "version": "4.17.15"},
    }})
    lock_deps = parse_package_lock(lock, "package-lock.json")
    assert [(d.name, d.version) for d in lock_deps] == [("lodash", "4.17.15")]

    # Malformed package-lock.json falls back to package.json; dev-requirements.txt & requirements/*.txt discovered
    (tmp_path / "package-lock.json").write_text("{corrupt")
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    (tmp_path / "dev-requirements.txt").write_text("pytest==8.0.0\n")
    (tmp_path / "requirements").mkdir()
    (tmp_path / "requirements" / "dev.txt").write_text("ruff==0.5.0\n")
    deps, manifests = collect_dependencies(tmp_path, Settings())
    assert "package.json" in manifests and "dev-requirements.txt" in manifests and "requirements/dev.txt" in manifests
    assert {d.name for d in deps} == {"lodash", "pytest", "ruff"}


def test_csv_leading_space_and_pdf_branch_escaping_and_triaged_table(monkeypatch, mem_db):
    assert csv_safe(" =1+1") == "' =1+1"

    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    monkeypatch.setattr(rl_config, "useA85", 0)
    with session_scope() as db:
        repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/b"))
        scan = crud.create_scan(db, repo)
        crud.update_scan(db, scan.id, branch="feat/a&b")
        f1 = NormalizedFinding(tool=Tool.BANDIT, rule_id="B602", severity=Severity.CRITICAL, file="a.py", line=1, code_snippet="x")
        f2 = NormalizedFinding(tool=Tool.BANDIT, rule_id="B101", severity=Severity.LOW, file="a.py", line=2, code_snippet="y")
        crud.save_results(db, scan.id, [f1, f2], files_scanned=1, total_lines=100, size_bytes=100,
                          languages={"Python": 1}, analyzer_results=[], score=79)
        rows = crud.all_findings(db, scan.id)
        crud.set_triage(db, crud.get_scan(db, scan.id), rows[1], status="false_positive",
                        reason="Test assertion is completely intentional.", username="analyst")
        scan_out = scan_to_out(crud.get_scan(db, scan.id))
        open_f = [FindingOut.model_validate(rows[0])]
    pdf = build_pdf(scan_out, {}, open_f, suppressed=1)
    assert b"a&amp;b" not in pdf  # must NOT double-escape '&' in PDF text
    assert b"Triaged" in pdf


def test_cli_scan_repo_handles_non_json_http_error_and_trailing_slash():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import scan_repo

    err = urllib.error.HTTPError("http://localhost:8000/api/scans", 502, "Bad Gateway", {}, io.BytesIO(b"<html>502</html>"))
    with patch("urllib.request.urlopen", side_effect=err):
        with pytest.raises(SystemExit) as exc:
            scan_repo.call("http://localhost:8000/", "/api/scans", {"url": "https://github.com/a/b"})
    assert "502" in str(exc.value) and "502</html>" in str(exc.value)

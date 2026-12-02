"""Pipeline tests: real Bandit + secrets + Semgrep (local rules); OSV and git are faked."""
import shutil
from contextlib import contextmanager

import pytest

from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.base import Analyzer, AnalyzerError, AnalyzerOutput
from app.analyzers.dependency_scan import DependencyAnalyzer
from app.analyzers.secrets_detector import SecretsAnalyzer
from app.analyzers.semgrep_runner import SemgrepAnalyzer
from app.config import Settings
from app.core import pipeline
from app.core.cloner import CloneTimeout, RepoNotFound
from app.core.pipeline import merge_findings, run_scan
from app.core.url_validator import parse_github_url
from app.analyzers.base import AnalyzerResult
from app.db import crud
from app.db.session import get_sessionmaker
from app.normalizer.schema import NormalizedFinding, Severity, Tool

from tests.conftest import LOCAL_RULES
from tests.test_dependency_scan import make_client

REPO = parse_github_url("https://github.com/OWASP/NodeGoat")


def settings():
    return Settings(database_url="sqlite:///:memory:", semgrep_configs=[LOCAL_RULES],
                    analyzer_timeout_seconds=180, osv_timeout_seconds=5)


def new_scan():
    db = get_sessionmaker()()
    scan = crud.create_scan(db, crud.get_or_create_repository(db, REPO))
    return db, scan.id


def full_analyzers(osv_vuln):
    return [BanditAnalyzer(), SemgrepAnalyzer(), SecretsAnalyzer(), DependencyAnalyzer(make_client(osv_vuln))]


def test_full_pipeline_end_to_end(mem_db, sample_repo, fake_clone, osv_vuln):
    db, sid = new_scan()
    clone = fake_clone(sample_repo)
    run_scan(sid, REPO, settings=settings(), analyzers=full_analyzers(osv_vuln), clone_fn=clone)

    scan = crud.get_scan(db, sid)
    assert scan.status == "completed", scan.error
    assert scan.commit_sha == "abc1234def5678" and scan.branch == "main"
    assert scan.files_scanned == 3 and scan.total_lines > 0 and scan.languages["Python"] == 1
    tools = {a["tool"]: a for a in scan.analyzer_results}
    assert set(tools) == {"bandit", "semgrep", "secrets", "osv", "correlation"}
    assert all(a["status"] == "ok" for a in tools.values()), tools
    assert tools["bandit"]["findings"] == 11 and tools["semgrep"]["findings"] == 3
    assert tools["secrets"]["findings"] == 2 and tools["osv"]["findings"] == 2
    assert scan.total_findings == 16                              # 18 reported by the tools, 2 duplicates merged
    assert "Merged 2" in tools["correlation"]["message"]
    assert scan.critical_count >= 3 and scan.high_count >= 1
    assert scan.score is not None and scan.score <= 79          # CRITICAL ceiling
    assert scan.started_at and scan.finished_at and scan.error is None

    findings, total = crud.query_findings(db, sid, limit=500)
    assert total == 16
    assert findings[0].severity == "CRITICAL"                    # worst first
    assert {f.tool for f in findings} == {"bandit", "semgrep", "secrets", "osv"}
    assert all(not f.file.startswith("/") for f in findings)
    assert not any("Sup3rS3cretPassw0rd!" in f.code_snippet for f in findings)  # redacted
    assert fake_clone.created
    for tmp in fake_clone.created:                                    # clone dir deleted
        assert not tmp.exists()


def test_partial_failure_still_completes(mem_db, sample_repo, fake_clone):
    """OSV unreachable (as in a locked-down network) must not sink the scan."""
    import httpx
    down = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(sample_repo),
             analyzers=[BanditAnalyzer(), SecretsAnalyzer(), DependencyAnalyzer(down)])
    scan = crud.get_scan(db, sid)
    assert scan.status == "completed"
    statuses = {a["tool"]: a["status"] for a in scan.analyzer_results}
    assert statuses == {"bandit": "ok", "secrets": "ok", "osv": "error", "correlation": "ok"}
    assert "OSV API request failed" in next(a["message"] for a in scan.analyzer_results if a["tool"] == "osv")
    assert scan.total_findings == 12                              # 13 reported, Bandit B105 merged into the secret


def test_all_analyzers_failing_marks_scan_failed(mem_db, sample_repo, fake_clone):
    class Broken(Analyzer):
        name = "broken"
        def analyze(self, ctx):
            raise AnalyzerError("tool exploded")
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(sample_repo), analyzers=[Broken(), Broken()])
    scan = crud.get_scan(db, sid)
    assert scan.status == "failed" and "All analyzers failed" in scan.error and "tool exploded" in scan.error
    assert scan.total_findings == 0 and scan.score is None


def test_repo_with_nothing_to_scan_completes_clean(mem_db, tmp_path, fake_clone):
    (tmp_path / "README.md").write_text("# nothing here")
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(tmp_path),
             analyzers=[BanditAnalyzer(), SemgrepAnalyzer(), SecretsAnalyzer()])
    scan = crud.get_scan(db, sid)
    assert scan.status == "completed" and scan.total_findings == 0 and scan.score == 100
    assert {a["status"] for a in scan.analyzer_results} == {"skipped", "ok"}


@pytest.mark.parametrize("exc,expected", [
    (RepoNotFound("Repository not found, or it is private. Only public repositories are supported."), "not found"),
    (CloneTimeout("Cloning exceeded the 120s time limit."), "120s"),
])
def test_clone_errors_become_friendly_failures(mem_db, exc, expected):
    @contextmanager
    def failing(parsed, settings):
        raise exc
        yield  # pragma: no cover
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=failing, analyzers=[])
    scan = crud.get_scan(db, sid)
    assert scan.status == "failed" and expected in scan.error


def test_unexpected_crash_hides_internal_details(mem_db, sample_repo, fake_clone):
    class Boom(Analyzer):
        name = "boom"
        def analyze(self, ctx):
            raise MemoryError("/srv/internal/path leaked?")

    def explode(results):
        raise RuntimeError("secret internal detail /srv/x")

    db, sid = new_scan()
    import app.core.pipeline as p
    orig = p.merge_findings
    p.merge_findings = explode
    try:
        run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(sample_repo), analyzers=[SecretsAnalyzer()])
    finally:
        p.merge_findings = orig
    scan = crud.get_scan(db, sid)
    assert scan.status == "failed" and scan.error == "Internal error while scanning this repository."
    assert "/srv" not in scan.error


def test_clone_dir_removed_even_when_analysis_crashes(mem_db, sample_repo, fake_clone):
    clone = fake_clone(sample_repo)
    class Crash(Analyzer):
        name = "crash"
        def analyze(self, ctx):
            raise RuntimeError("x")
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=clone, analyzers=[Crash()])
    assert fake_clone.created and all(not p.exists() for p in fake_clone.created)


def test_findings_capped_per_scan(mem_db, sample_repo, fake_clone, monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_FINDINGS_PER_SCAN", 5)
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(sample_repo),
             analyzers=[BanditAnalyzer(), SecretsAnalyzer()])
    scan = crud.get_scan(db, sid)
    assert scan.total_findings == 5
    assert any(a["tool"] == "pipeline" and "most severe" in a["message"] for a in scan.analyzer_results)
    kept = crud.all_findings(db, sid)
    assert min(f.severity_rank for f in kept) >= 2    # the cheap LOW ones were the ones dropped


def test_merge_findings_dedupes_and_sorts():
    def f(rule, sev, file="a.py", line=1):
        return NormalizedFinding(tool=Tool.BANDIT, rule_id=rule, severity=sev, file=file, line=line, code_snippet=rule)
    r1 = AnalyzerResult("bandit", "ok", [f("a", Severity.LOW), f("b", Severity.CRITICAL, line=9)])
    r2 = AnalyzerResult("bandit", "ok", [f("a", Severity.LOW)])           # exact duplicate
    merged = merge_findings([r1, r2])
    assert [m.rule_id for m in merged] == ["b", "a"]


def test_concurrent_scan_limit_uses_semaphore(mem_db, sample_repo, fake_clone):
    s = Settings(database_url="sqlite:///:memory:", max_concurrent_scans=1)
    sem = pipeline._scan_slots(s)
    assert sem is pipeline._scan_slots(s)  # singleton


# ------------------------------------------------------------------ context adjustments end to end
def test_pipeline_tags_and_lowers_confidence_by_context(mem_db, tmp_path, fake_clone):
    gh = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    files = {
        "src/config.py": 'DB_PASSWORD = "Sup3rS3cretPassw0rd!"\n',
        "tests/helpers/creds.py": 'DB_PASSWORD = "Sup3rS3cretPassw0rd!"\n',
        "tests/fixtures/token.py": f'TOKEN = "{gh}"\n',
        "docs/guide.md": f"export GITHUB_TOKEN={gh}\n",
        "src/app.py": "import subprocess\n\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
    }
    for rel, text_ in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text_)
    db, sid = new_scan()
    run_scan(sid, REPO, settings=settings(), clone_fn=fake_clone(tmp_path), analyzers=[BanditAnalyzer(), SecretsAnalyzer()])
    got = {(f.file, f.rule_id): f for f in crud.all_findings(db, sid)}

    real = got[("src/config.py", "hardcoded-password")]
    assert real.tags == ["corroborated"] and real.confidence == "HIGH"         # Bandit B105 agrees: raised one step
    assert real.corroboration == [{"tool": "bandit", "rule_id": "B105", "severity": "LOW"}]
    in_tests = got[("tests/helpers/creds.py", "hardcoded-password")]
    assert in_tests.tags == ["test-code"] and in_tests.confidence == "LOW"     # same issue, lower trust
    assert in_tests.severity == real.severity                                   # impact is unchanged
    tok_test = got[("tests/fixtures/token.py", "github-token")]
    assert tok_test.tags == ["test-code"] and tok_test.confidence == "MEDIUM"  # HIGH -> one step down
    tok_doc = got[("docs/guide.md", "github-token")]
    assert tok_doc.tags == ["example-code"] and tok_doc.confidence == "MEDIUM"
    imp = got[("src/app.py", "B404")]
    assert imp.tags == ["import-only"] and imp.confidence == "LOW"             # import rule capped
    assert got[("src/app.py", "B602")].tags == [] and got[("src/app.py", "B602")].confidence == "HIGH"
    assert crud.get_scan(db, sid).total_findings == len(got)                    # nothing was dropped


def test_context_adjustment_lowers_score_weight():
    from app.core.scoring import compute_score
    plain = compute_score([("MEDIUM", "MEDIUM")] * 20, 1000)
    lowered = compute_score([("MEDIUM", "LOW")] * 20, 1000)
    assert lowered > plain

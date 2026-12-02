"""Shared pytest fixtures."""
import json
import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
RECORDED_ROOT = "/tmp/fixture_repo"  # path baked into the recorded tool output


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def sample_repo(tmp_path) -> Path:
    """A fresh copy of the intentionally vulnerable sample repo."""
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURES / "sample_repo", dest)
    return dest


@pytest.fixture
def taint_repo(tmp_path) -> Path:
    dest = tmp_path / "taint"
    shutil.copytree(FIXTURES / "taint_repo", dest)
    return dest


@pytest.fixture
def load_recorded():
    """Load recorded tool JSON, rewriting the recorded repo path to ``root``."""
    def _load(name: str, root: Path) -> dict:
        raw = (FIXTURES / name).read_text(encoding="utf-8")
        root_s = root.as_posix()
        return json.loads(raw.replace(RECORDED_ROOT, root_s).replace("/tmp/taint_repo", root_s))
    return _load


@pytest.fixture
def osv_vuln():
    def _load(name: str) -> dict:
        return json.loads((FIXTURES / name).read_text())
    return _load


# ---------------------------------------------------------------- pipeline / API helpers
import tempfile
from contextlib import contextmanager

from app.core.cloner import CloneResult, dir_size

LOCAL_RULES = str((FIXTURES / "semgrep_local_rules.yml").resolve())


@pytest.fixture
def fake_clone():
    """Factory for a clone function that 'clones' a local directory (no network).

    Records every temp dir it creates so tests can assert they were cleaned up.
    """
    created: list[Path] = []

    def factory(source: Path):
        @contextmanager
        def clone_fn(parsed, settings):
            base = Path(tempfile.mkdtemp(prefix="fakeclone-"))
            dest = base / "repo"
            shutil.copytree(source, dest)
            created.append(base)
            try:
                yield CloneResult(path=dest, commit_sha="abc1234def5678", branch="main", size_bytes=dir_size(dest))
            finally:
                shutil.rmtree(base, ignore_errors=True)
        return clone_fn

    factory.created = created
    return factory


@pytest.fixture
def mem_db():
    from app.db.session import init_engine
    init_engine("sqlite:///:memory:")
    yield


# ---------------------------------------------------------------- API fixtures
def api_settings(**kw):
    from app.config import Settings
    return Settings(database_url="sqlite:///:memory:", semgrep_configs=[LOCAL_RULES],
                    analyzer_timeout_seconds=180, osv_timeout_seconds=5, **kw)


@pytest.fixture(autouse=True)
def _api_env(monkeypatch):
    """Generous rate limits by default; tests that check limiting override the env var."""
    from app.api.limiter import limiter
    from app.config import get_settings
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_SCAN", "1000/minute")
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_EXPORT", "1000/minute")
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_LOGIN", "1000/minute")
    get_settings.cache_clear()
    limiter.reset()
    yield
    get_settings.cache_clear()
    limiter.reset()


@pytest.fixture
def idle_client(monkeypatch):
    """API client where started scans stay 'queued' (the background job is only recorded)."""
    from fastapi.testclient import TestClient
    from app.main import create_app
    calls = []
    monkeypatch.setattr("app.api.scans.run_scan", lambda scan_id, parsed: calls.append((scan_id, parsed)))
    with TestClient(create_app(api_settings())) as client:
        client.calls = calls
        yield client


@pytest.fixture
def client(monkeypatch, sample_repo, fake_clone, osv_vuln):
    """API client where scans really run (synchronously) against a local copy of the sample repo.

    Real Bandit, secrets detector and Semgrep (local rules) run; OSV and git are faked.
    """
    from fastapi.testclient import TestClient
    from app.analyzers.bandit_runner import BanditAnalyzer
    from app.analyzers.dependency_scan import DependencyAnalyzer
    from app.analyzers.secrets_detector import SecretsAnalyzer
    from app.analyzers.semgrep_runner import SemgrepAnalyzer
    from app.core.pipeline import run_scan
    from app.main import create_app
    from tests.test_dependency_scan import make_client

    state = {"source": sample_repo}

    def sync_run(scan_id, parsed):
        run_scan(scan_id, parsed, settings=api_settings(), clone_fn=fake_clone(state["source"]),
                 analyzers=[BanditAnalyzer(), SemgrepAnalyzer(), SecretsAnalyzer(),
                            DependencyAnalyzer(make_client(osv_vuln))])

    monkeypatch.setattr("app.api.scans.run_scan", sync_run)
    with TestClient(create_app(api_settings())) as c:
        c.state_ = state
        yield c


# ---------------------------------------------------------------- authenticated API fixtures
PASSWORDS = {"admin": "admin-password-123", "analyst": "analyst-password-1", "viewer": "viewer-password-12"}
CSRF = {"X-Requested-With": "SecScan"}


def make_users():
    from app.auth import service
    from app.db.session import session_scope
    with session_scope() as db:
        for name, pw in PASSWORDS.items():
            service.create_user(db, name, pw, name)


def login(client, who: str, password: str | None = None):
    return client.post("/api/auth/login", json={"username": who, "password": password or PASSWORDS[who]}, headers=CSRF)


@pytest.fixture
def auth_idle(monkeypatch):
    """Auth-on API where started scans stay queued; admin / analyst / viewer exist (nobody signed in)."""
    from fastapi.testclient import TestClient
    from app.main import create_app
    calls = []
    monkeypatch.setattr("app.api.scans.run_scan", lambda scan_id, parsed: calls.append((scan_id, parsed)))
    with TestClient(create_app(api_settings(auth_mode="on", login_max_failures=3, login_lockout_minutes=5))) as c:
        make_users()
        c.calls = calls
        yield c


@pytest.fixture
def auth_client(monkeypatch, sample_repo, fake_clone, osv_vuln):
    """Auth-on API where scans really run on the sample repo (like `client`), users created, nobody signed in."""
    from fastapi.testclient import TestClient
    from app.analyzers.bandit_runner import BanditAnalyzer
    from app.analyzers.dependency_scan import DependencyAnalyzer
    from app.analyzers.secrets_detector import SecretsAnalyzer
    from app.analyzers.semgrep_runner import SemgrepAnalyzer
    from app.core.pipeline import run_scan
    from app.main import create_app
    from tests.test_dependency_scan import make_client

    state = {"source": sample_repo}

    def sync_run(scan_id, parsed):
        run_scan(scan_id, parsed, settings=api_settings(), clone_fn=fake_clone(state["source"]),
                 analyzers=[BanditAnalyzer(), SemgrepAnalyzer(), SecretsAnalyzer(), DependencyAnalyzer(make_client(osv_vuln))])

    monkeypatch.setattr("app.api.scans.run_scan", sync_run)
    with TestClient(create_app(api_settings(auth_mode="on", login_max_failures=3))) as c:
        make_users()
        c.state_ = state
        yield c

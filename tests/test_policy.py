"""Server-side scan policy (core/policy.py)."""
import pytest
from pydantic import ValidationError

from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.base import AnalysisContext, run_analyzer, resolve_binary, AnalyzerError
from app.analyzers.secrets_detector import SecretsAnalyzer
from app.config import Settings
from app.core.language_detect import detect_languages
from app.core.pipeline import run_scan
from app.core.policy import Policy, describe_dropped, rule_key
from app.core.url_validator import parse_github_url
from app.db import crud
from app.db.session import get_sessionmaker
from app.normalizer.schema import NormalizedFinding, Severity, Tool
from tests.test_api import start


def F(tool, rule, sev=Severity.MEDIUM, conf="MEDIUM", **kw):
    return NormalizedFinding(tool=tool, rule_id=rule, severity=sev, file="a.py", line=1, confidence=conf, **kw)


def policy(**kw):
    return Policy.from_settings(Settings(database_url="sqlite:///:memory:", **kw))


# ------------------------------------------------------------------ rule allow / deny lists
def test_default_policy_changes_nothing():
    items = [F(Tool.BANDIT, "B101", Severity.LOW, "LOW"), F(Tool.SECRETS, "x", Severity.CRITICAL, None)]
    p = policy()
    assert p.filter_rules(items) == (items, {}) and p.filter_levels(items) == (items, {})


@pytest.mark.parametrize("pattern,dropped", [
    ("bandit:B101", {"B101"}),
    ("bandit:B1*", {"B101", "B105"}),                          # wildcard on rule id
    ("BANDIT:b101", {"B101"}),                                  # case-insensitive
    ("semgrep:*.audit.*", {"javascript.lang.audit.eval"}),      # dotted semgrep ids
    ("secrets:*", {"hardcoded-password"}),                      # whole tool
    ("*:*eval*", {"javascript.lang.audit.eval"}),
    ("bandit:B999", set()),
])
def test_deny_patterns(pattern, dropped):
    items = [F(Tool.BANDIT, "B101"), F(Tool.BANDIT, "B105"), F(Tool.SEMGREP, "javascript.lang.audit.eval"),
             F(Tool.SECRETS, "hardcoded-password")]
    kept, counts = policy(policy_rule_deny=[pattern]).filter_rules(items)
    assert {f.rule_id for f in items} - {f.rule_id for f in kept} == dropped
    assert counts == ({"deny list": len(dropped)} if dropped else {})


def test_allow_list_keeps_only_matches_and_deny_wins():
    items = [F(Tool.BANDIT, "B101"), F(Tool.BANDIT, "B602"), F(Tool.SECRETS, "jwt")]
    kept, counts = policy(policy_rule_allow=["bandit:*"]).filter_rules(items)
    assert [f.rule_id for f in kept] == ["B101", "B602"] and counts == {"not in allow list": 1}
    kept, counts = policy(policy_rule_allow=["bandit:*"], policy_rule_deny=["bandit:B101"]).filter_rules(items)
    assert [f.rule_id for f in kept] == ["B602"] and counts == {"deny list": 1, "not in allow list": 1}


def test_rule_key():
    assert rule_key(F(Tool.SEMGREP, "A.B.C")) == "semgrep:a.b.c"


# ------------------------------------------------------------------ minimum severity / confidence
def test_min_severity():
    items = [F(Tool.BANDIT, "l", Severity.LOW), F(Tool.BANDIT, "m", Severity.MEDIUM), F(Tool.BANDIT, "h", Severity.HIGH),
             F(Tool.BANDIT, "c", Severity.CRITICAL)]
    kept, counts = policy(policy_min_severity="HIGH").filter_levels(items)
    assert [f.rule_id for f in kept] == ["h", "c"] and counts == {"below min severity HIGH": 2}
    assert len(policy(policy_min_severity="LOW").filter_levels(items)[0]) == 4


def test_min_confidence_treats_unknown_as_medium():
    items = [F(Tool.BANDIT, "hi", conf="HIGH"), F(Tool.BANDIT, "med", conf="MEDIUM"), F(Tool.BANDIT, "lo", conf="LOW"),
             F(Tool.BANDIT, "unk", conf=None)]
    kept, counts = policy(policy_min_confidence="MEDIUM").filter_levels(items)
    assert [f.rule_id for f in kept] == ["hi", "med", "unk"] and counts == {"below min confidence MEDIUM": 1}
    kept, _ = policy(policy_min_confidence="HIGH").filter_levels(items)
    assert [f.rule_id for f in kept] == ["hi"]


def test_severity_check_comes_first_in_reporting():
    kept, counts = policy(policy_min_severity="HIGH", policy_min_confidence="HIGH").filter_levels(
        [F(Tool.BANDIT, "x", Severity.LOW, "LOW")])
    assert kept == [] and counts == {"below min severity HIGH": 1}


def test_invalid_settings_are_rejected_at_startup():
    for bad in ({"policy_min_severity": "SEVERE"}, {"policy_min_confidence": "very"}, {"policy_rule_deny": "not-a-list"}):
        with pytest.raises(ValidationError):
            Settings(**bad)


def test_snapshot_and_description():
    p = policy(policy_rule_deny=["Bandit:B101"], policy_min_confidence="MEDIUM", bandit_ignore_nosec=False)
    assert p.snapshot() == {"min_severity": "LOW", "min_confidence": "MEDIUM", "rule_allow": [],
                            "rule_deny": ["bandit:b101"], "bandit_ignore_nosec": False}
    assert describe_dropped({}, {}) is None
    assert describe_dropped({"deny list": 2}, {"deny list": 1, "below min severity HIGH": 4}) == \
        "Server policy hid 7 finding(s) (deny list: 3, below min severity HIGH: 4)."


# ------------------------------------------------------------------ Bandit '# nosec' toggle (real Bandit)
def _bandit_available():
    try:
        resolve_binary("bandit")
        return True
    except AnalyzerError:
        return False


@pytest.mark.skipif(not _bandit_available(), reason="bandit not installed")
def test_nosec_toggle_with_real_bandit(tmp_path):
    (tmp_path / "a.py").write_text("import subprocess\nsubprocess.call('ls', shell=True)  # nosec\n")
    def rules(**kw):
        ctx = AnalysisContext(root=tmp_path, languages=detect_languages(tmp_path), settings=Settings(**kw))
        return {f.rule_id for f in run_analyzer(BanditAnalyzer(), ctx).findings}
    assert "B602" in rules()                                       # default: audit view, '# nosec' ignored
    assert "B602" in rules(bandit_ignore_nosec=True)
    assert "B602" not in rules(bandit_ignore_nosec=False)          # operator chose to honour '# nosec'


def test_nosec_flag_in_command(monkeypatch, tmp_path):
    from app.analyzers import bandit_runner
    seen = []
    monkeypatch.setattr(bandit_runner, "resolve_binary", lambda n: "bandit")
    monkeypatch.setattr(bandit_runner, "run_tool", lambda cmd, **kw: seen.append(cmd) or (0, b'{"results": []}', ""))
    (tmp_path / "a.py").write_text("x = 1\n")
    for flag in (True, False):
        ctx = AnalysisContext(root=tmp_path, languages=detect_languages(tmp_path), settings=Settings(bandit_ignore_nosec=flag))
        BanditAnalyzer().analyze(ctx)
    assert "--ignore-nosec" in seen[0] and "--ignore-nosec" not in seen[1]


# ------------------------------------------------------------------ pipeline + API
REPO = parse_github_url("https://github.com/OWASP/NodeGoat")


def _scan(mem_db, repo_dir, fake_clone, **policy_kw):
    st = Settings(database_url="sqlite:///:memory:", **policy_kw)
    db = get_sessionmaker()()
    scan = crud.create_scan(db, crud.get_or_create_repository(db, REPO))
    sid = scan.id
    del scan
    run_scan(sid, REPO, settings=st, clone_fn=fake_clone(repo_dir), analyzers=[BanditAnalyzer(), SecretsAnalyzer()])
    return db, sid


def test_pipeline_applies_policy_reports_it_and_stores_snapshot(mem_db, sample_repo, fake_clone):
    db, sid = _scan(mem_db, sample_repo, fake_clone, policy_rule_deny=["bandit:B40*"], policy_min_severity="HIGH")
    scan = crud.get_scan(db, sid)
    rules = {f.rule_id for f in crud.all_findings(db, sid)}
    assert not rules & {"B403", "B404"}                                          # denied
    assert all(f.severity_rank >= 3 for f in crud.all_findings(db, sid))         # nothing below HIGH
    note = next(a for a in scan.analyzer_results if a["tool"] == "policy")["message"]
    assert note.startswith("Server policy hid") and "deny list: 2" in note and "below min severity HIGH" in note
    assert scan.policy["rule_deny"] == ["bandit:b40*"] and scan.policy["min_severity"] == "HIGH"


def test_pipeline_without_policy_has_no_policy_note(mem_db, sample_repo, fake_clone):
    db, sid = _scan(mem_db, sample_repo, fake_clone)
    scan = crud.get_scan(db, sid)
    assert not any(a["tool"] == "policy" for a in scan.analyzer_results)
    assert scan.policy["min_severity"] == "LOW" and scan.policy["bandit_ignore_nosec"] is True


def test_allow_list_in_pipeline(mem_db, sample_repo, fake_clone):
    db, sid = _scan(mem_db, sample_repo, fake_clone, policy_rule_allow=["secrets:*"])
    assert {f.tool for f in crud.all_findings(db, sid)} == {"secrets"}


def test_min_confidence_policy_hides_import_only_and_context_lowered_findings(mem_db, sample_repo, fake_clone):
    db, sid = _scan(mem_db, sample_repo, fake_clone, policy_min_confidence="MEDIUM")
    assert all(f.confidence != "LOW" for f in crud.all_findings(db, sid))
    assert "B404" not in {f.rule_id for f in crud.all_findings(db, sid)}


def test_policy_denied_findings_cannot_corroborate(mem_db, sample_repo, fake_clone):
    """A rule the operator denied is gone *before* correlation, so it can't raise another finding's confidence."""
    db, sid = _scan(mem_db, sample_repo, fake_clone, policy_rule_deny=["bandit:B105"])
    pw = next(f for f in crud.all_findings(db, sid) if f.rule_id == "hardcoded-password" and f.file == "app.py")
    assert pw.corroboration == [] and "corroborated" not in pw.tags and pw.confidence == "MEDIUM"


def test_policy_endpoint_and_scan_output(client):
    assert client.get("/api/policy").json() == {
        "min_severity": "LOW", "min_confidence": "LOW", "rule_allow": [], "rule_deny": [], "bandit_ignore_nosec": True}
    sid = start(client)["id"]
    assert client.get(f"/api/scans/{sid}").json()["policy"]["min_severity"] == "LOW"

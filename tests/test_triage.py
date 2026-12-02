import csv
import io
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.semgrep_runner import SemgrepAnalyzer
from app.core.pipeline import run_scan
from app.core.url_validator import parse_github_url
from app.db import crud
from app.db.models import Finding, Scan, TriageDecision, utcnow
from app.db.session import get_sessionmaker, session_scope
from tests.conftest import CSRF, LOCAL_RULES, login

URL = "https://github.com/OWASP/NodeGoat"
REASON = "Reviewed: test-only code path, never reachable in production."


def scan_as(client, who="analyst", url=URL):
    login(client, who)
    r = client.post("/api/scans", json={"url": url}, headers=CSRF)
    assert r.status_code == 202, r.text
    return r.json()["id"]


def finding(client, sid, rule, **params):
    items = client.get(f"/api/scans/{sid}/findings", params={"q": rule, "limit": 100, **params}).json()["items"]
    return next(f for f in items if f["rule_id"] == rule)


def triage(client, sid, fid, status="false_positive", reason=REASON, **extra):
    return client.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": status, "reason": reason, **extra}, headers=CSRF)


def scan(client, sid):
    return client.get(f"/api/scans/{sid}").json()


def total(client, sid, **params):
    return client.get(f"/api/scans/{sid}/findings", params={"limit": 1, **params}).json()["total"]


def time_passes():
    """Consistent timeline: the scan's numbers were computed 2 days ago, and every decision expired 1 day ago."""
    with session_scope() as db:
        db.execute(update(TriageDecision).values(expires_at=utcnow() - timedelta(days=1)))
        db.execute(update(Scan).values(triage_computed_at=utcnow() - timedelta(days=2)))


# ------------------------------------------------------------------ who may triage
def test_triage_needs_an_authenticated_analyst(auth_client):
    sid = scan_as(auth_client)
    fid = finding(auth_client, sid, "B608")["id"]
    url = f"/api/scans/{sid}/findings/{fid}/triage"
    body = {"status": "false_positive", "reason": REASON}
    auth_client.cookies.clear()
    assert auth_client.post(url, json=body, headers=CSRF).status_code == 401              # anonymous
    login(auth_client, "viewer")
    r = auth_client.post(url, json=body, headers=CSRF)
    assert r.status_code == 403 and "analyst" in r.json()["detail"]                       # viewer
    assert auth_client.delete(url, headers=CSRF).status_code == 403
    login(auth_client, "analyst")
    assert auth_client.post(url, json=body).status_code == 403                            # cookie without CSRF header
    assert auth_client.post(url, json=body, headers=CSRF).status_code == 200              # analyst
    assert total(auth_client, sid, triage="suppressed") == 1


def test_triage_is_refused_when_auth_is_off(client):
    """Without accounts there is nobody to attribute a decision to, so nobody can suppress anything."""
    sid = client.post("/api/scans", json={"url": URL}).json()["id"]
    fid = client.get(f"/api/scans/{sid}/findings").json()["items"][0]["id"]
    r = client.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "false_positive", "reason": REASON})
    assert r.status_code == 403 and "SECSCAN_AUTH_MODE=on" in r.json()["detail"]
    assert client.delete(f"/api/scans/{sid}/findings/{fid}/triage").status_code == 403
    assert client.get(f"/api/scans/{sid}").json()["suppressed_count"] == 0
    assert client.get("/api/triage", params={"repo": "OWASP/NodeGoat"}).json() == []      # reading is fine


def test_bearer_token_can_triage_without_csrf_header(auth_client):
    sid = scan_as(auth_client)
    fid = finding(auth_client, sid, "B608")["id"]
    raw = auth_client.post("/api/auth/tokens", json={"name": "ci"}, headers=CSRF).json()["token"]
    script = TestClient(auth_client.app)
    r = script.post(f"/api/scans/{sid}/findings/{fid}/triage", json={"status": "false_positive", "reason": REASON},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200 and r.json()["triage"]["created_by"] == "analyst"


# ------------------------------------------------------------------ effect on findings, counts and score
def test_false_positive_hides_the_finding_and_updates_counts(auth_client):
    sid = scan_as(auth_client)
    before = scan(auth_client, sid)
    f = finding(auth_client, sid, "B608")
    assert f["severity"] == "MEDIUM" and f["triage"] is None

    r = triage(auth_client, sid, f["id"])
    assert r.status_code == 200
    t = r.json()["triage"]
    assert t["status"] == "false_positive" and t["reason"] == REASON and t["created_by"] == "analyst"
    assert t["expires_at"] is None                                                       # false positives don't expire

    after = scan(auth_client, sid)
    assert after["total_findings"] == before["total_findings"]                           # nothing is deleted
    assert after["suppressed_count"] == 1
    assert after["counts"]["medium"] == before["counts"]["medium"] - 1
    assert after["counts"]["critical"] == before["counts"]["critical"]
    assert after["raw_score"] == before["raw_score"] == before["score"]                  # raw never changes
    assert after["score"] >= after["raw_score"]

    assert total(auth_client, sid, triage="open") == before["total_findings"] - 1
    assert total(auth_client, sid, triage="suppressed") == 1
    assert total(auth_client, sid) == before["total_findings"]                           # default: everything, with the flag
    assert finding(auth_client, sid, "B608")["triage"]["status"] == "false_positive"
    s = auth_client.get(f"/api/scans/{sid}/summary").json()
    assert sum(s["severity_counts"].values()) == before["total_findings"] - 1            # charts show open findings
    s_all = auth_client.get(f"/api/scans/{sid}/summary", params={"include_suppressed": "true"}).json()
    assert sum(s_all["severity_counts"].values()) == before["total_findings"]


def test_triaging_the_criticals_lifts_the_score_ceiling_and_revoking_restores_it(auth_client):
    sid = scan_as(auth_client)
    before = scan(auth_client, sid)
    crit = auth_client.get(f"/api/scans/{sid}/findings", params={"severity": "CRITICAL", "limit": 50}).json()["items"]
    assert len(crit) >= 3
    for f in crit:
        assert triage(auth_client, sid, f["id"]).status_code == 200
    mid = scan(auth_client, sid)
    assert mid["counts"]["critical"] == 0 and mid["suppressed_count"] == len(crit)
    assert mid["score"] > before["score"] and mid["raw_score"] == before["raw_score"]   # "79" ceiling no longer applies
    for f in crit:
        assert auth_client.delete(f"/api/scans/{sid}/findings/{f['id']}/triage", headers=CSRF).status_code == 200
    restored = scan(auth_client, sid)
    assert restored["score"] == before["score"] and restored["counts"] == before["counts"]
    assert restored["suppressed_count"] == 0


def test_revoke_reopens_and_keeps_an_audit_trail(auth_client):
    sid = scan_as(auth_client)
    f = finding(auth_client, sid, "B608")
    triage(auth_client, sid, f["id"])
    url = f"/api/scans/{sid}/findings/{f['id']}/triage"
    r = auth_client.delete(url, headers=CSRF)
    assert r.status_code == 200 and r.json()["triage"] is None
    assert total(auth_client, sid, triage="suppressed") == 0
    assert auth_client.delete(url, headers=CSRF).status_code == 404                      # nothing left to revoke

    login(auth_client, "admin")
    assert auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat"}).json() == []   # no active decisions
    history = auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat", "include_inactive": "true"}).json()
    assert len(history) == 1
    assert history[0]["active"] is False and history[0]["revoked_by"] == "analyst" and history[0]["revoked_at"]
    assert history[0]["reason"] == REASON                                                 # still on record


def test_a_new_decision_supersedes_the_old_one(auth_client):
    sid = scan_as(auth_client)
    f = finding(auth_client, sid, "B608")
    triage(auth_client, sid, f["id"], "false_positive", "First thought it was a false positive.")
    r = triage(auth_client, sid, f["id"], "accepted_risk", "Actually real, but we accept it for now.")
    assert r.json()["triage"]["status"] == "accepted_risk"
    active = auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat"}).json()
    assert len(active) == 1 and active[0]["status"] == "accepted_risk"
    everything = auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat", "include_inactive": "true"}).json()
    assert [d["active"] for d in everything] == [True, False]                             # newest first, old one kept
    assert scan(auth_client, sid)["suppressed_count"] == 1


# ------------------------------------------------------------------ decisions follow the finding across scans
def test_decision_applies_to_old_and_future_scans_of_the_repository(auth_client):
    first = scan_as(auth_client)
    f = finding(auth_client, first, "B608")
    second = auth_client.post("/api/scans", json={"url": URL}, headers=CSRF).json()["id"]
    assert scan(auth_client, second)["suppressed_count"] == 0
    triage(auth_client, second, finding(auth_client, second, "B608")["id"])              # decide on the NEWER scan
    assert scan(auth_client, first)["suppressed_count"] == 1                              # ...and the older one follows
    assert finding(auth_client, first, "B608")["triage"]["reason"] == REASON
    third = auth_client.post("/api/scans", json={"url": URL}, headers=CSRF).json()["id"]
    s3 = scan(auth_client, third)
    assert s3["suppressed_count"] == 1                                                    # a later scan starts out triaged
    assert finding(auth_client, third, "B608")["triage"]["status"] == "false_positive"
    assert f["fingerprint"] == finding(auth_client, third, "B608")["fingerprint"]


def test_decision_survives_line_number_shifts(auth_client):
    first = scan_as(auth_client)
    triage(auth_client, first, finding(auth_client, first, "B608")["id"])
    app_py = auth_client.state_["source"] / "app.py"
    app_py.write_text('"""padding"""\n\n\n\n' + app_py.read_text())                       # every line moves down
    second = auth_client.post("/api/scans", json={"url": URL}, headers=CSRF).json()["id"]
    moved = finding(auth_client, second, "B608")
    assert moved["line"] > finding(auth_client, first, "B608")["line"]
    assert moved["triage"] is not None                                                    # fingerprints ignore line numbers


def test_decisions_are_scoped_to_one_repository(auth_client):
    a = scan_as(auth_client)
    triage(auth_client, a, finding(auth_client, a, "B608")["id"])
    b = auth_client.post("/api/scans", json={"url": "https://github.com/other/repo"}, headers=CSRF).json()["id"]
    assert finding(auth_client, b, "B608")["fingerprint"] == finding(auth_client, a, "B608")["fingerprint"]   # same code
    assert scan(auth_client, b)["suppressed_count"] == 0 and finding(auth_client, b, "B608")["triage"] is None
    assert auth_client.get("/api/triage", params={"repo": "other/repo"}).json() == []


def test_a_decision_only_covers_that_finding(auth_client):
    sid = scan_as(auth_client)
    triage(auth_client, sid, finding(auth_client, sid, "B608")["id"])
    assert finding(auth_client, sid, "B324")["triage"] is None and finding(auth_client, sid, "B506")["triage"] is None


# ------------------------------------------------------------------ expiry
def test_accepted_risk_expires_by_default_and_false_positive_does_not(auth_client):
    sid = scan_as(auth_client)
    ar = triage(auth_client, sid, finding(auth_client, sid, "B608")["id"], "accepted_risk").json()["triage"]
    fp = triage(auth_client, sid, finding(auth_client, sid, "B324")["id"], "false_positive").json()["triage"]
    custom = triage(auth_client, sid, finding(auth_client, sid, "B506")["id"], "accepted_risk", expires_in_days=7).json()["triage"]
    days = lambda t: (datetime.fromisoformat(t["expires_at"].replace("Z", "+00:00")) - utcnow()).total_seconds() / 86400  # noqa: E731
    assert 89 < days(ar) < 91                                                             # server default: 90 days
    assert fp["expires_at"] is None
    assert 6 < days(custom) < 8


def test_expired_decisions_reopen_the_finding_and_restore_the_numbers(auth_client):
    sid = scan_as(auth_client)
    before = scan(auth_client, sid)
    f = finding(auth_client, sid, "B602")                                                 # a CRITICAL
    triage(auth_client, sid, f["id"], "accepted_risk", expires_in_days=1)
    assert scan(auth_client, sid)["counts"]["critical"] == before["counts"]["critical"] - 1
    time_passes()
    back = scan(auth_client, sid)                                                         # lazily noticed on read
    assert back["suppressed_count"] == 0 and back["counts"] == before["counts"] and back["score"] == before["score"]
    assert finding(auth_client, sid, "B602")["triage"] is None
    assert total(auth_client, sid, triage="open") == before["total_findings"]
    assert auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat"}).json() == []
    old = auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat", "include_inactive": "true"}).json()
    assert len(old) == 1 and old[0]["active"] is False                                    # expired, kept for the record


def test_expiry_is_noticed_when_listing_scans_and_findings(auth_client):
    sid = scan_as(auth_client)
    triage(auth_client, sid, finding(auth_client, sid, "B608")["id"], "accepted_risk", expires_in_days=1)
    time_passes()
    assert auth_client.get("/api/scans").json()["items"][0]["suppressed_count"] == 0       # history list
    assert auth_client.get(f"/api/scans/{sid}/findings", params={"triage": "suppressed"}).json()["total"] == 0


# ------------------------------------------------------------------ validation
@pytest.mark.parametrize("payload", [
    {"status": "false_positive", "reason": "too short"},
    {"status": "false_positive", "reason": "   padded   "},
    {"status": "false_positive", "reason": "x" * 1001},
    {"status": "wont_fix", "reason": REASON},
    {"status": "accepted_risk", "reason": REASON, "expires_in_days": 0},
    {"status": "accepted_risk", "reason": REASON, "expires_in_days": 366},
    {"status": "accepted_risk", "reason": REASON, "expires_in_days": "soon"},
    {"reason": REASON}, {"status": "false_positive"}, {},
])
def test_triage_input_validation(auth_client, payload):
    sid = scan_as(auth_client)
    fid = finding(auth_client, sid, "B608")["id"]
    assert auth_client.post(f"/api/scans/{sid}/findings/{fid}/triage", json=payload, headers=CSRF).status_code == 422
    assert scan(auth_client, sid)["suppressed_count"] == 0


def test_unknown_and_foreign_findings_404(auth_client):
    a = scan_as(auth_client)
    fid = finding(auth_client, a, "B608")["id"]
    b = auth_client.post("/api/scans", json={"url": "https://github.com/other/repo"}, headers=CSRF).json()["id"]
    body = {"status": "false_positive", "reason": REASON}
    assert auth_client.post(f"/api/scans/{a}/findings/999999/triage", json=body, headers=CSRF).status_code == 404
    assert auth_client.post(f"/api/scans/999999/findings/{fid}/triage", json=body, headers=CSRF).status_code == 404
    assert auth_client.post(f"/api/scans/{b}/findings/{fid}/triage", json=body, headers=CSRF).status_code == 404   # not in that scan


def test_reason_is_trimmed_and_stored_verbatim(auth_client):
    sid = scan_as(auth_client)
    nasty = "  <script>alert(1)</script> ' OR 1=1 -- reviewed and harmless  "
    t = triage(auth_client, sid, finding(auth_client, sid, "B608")["id"], reason=nasty).json()["triage"]
    assert t["reason"] == nasty.strip()                                   # data, not markup: the UI renders it as text


def test_listing_requires_a_known_repo_and_a_valid_name(auth_client):
    login(auth_client, "viewer")
    assert auth_client.get("/api/triage", params={"repo": "nobody/nothing"}).status_code == 404
    assert auth_client.get("/api/triage", params={"repo": "bad repo!"}).status_code == 422
    assert auth_client.get("/api/triage").status_code == 422


def test_triage_filter_param_validation(auth_client):
    sid = scan_as(auth_client)
    assert auth_client.get(f"/api/scans/{sid}/findings", params={"triage": "bogus"}).status_code == 422


# ------------------------------------------------------------------ merged (corroborated) findings
def test_triaging_a_merged_finding_records_every_fingerprint(auth_client):
    sid = scan_as(auth_client)
    f = finding(auth_client, sid, "B602")                                                 # Bandit + Semgrep merged
    assert f["corroboration"] and "corroborated" in f["tags"]
    triage(auth_client, sid, f["id"])
    with session_scope() as db:
        rows = db.scalars(select(TriageDecision)).all()
        assert len(rows) == 2 and len({r.group_key for r in rows}) == 1                    # one decision, two fingerprints
        merged = db.scalars(select(Finding.merged_fingerprints).where(Finding.id == f["id"])).one()
        assert {r.fingerprint for r in rows} == {f["fingerprint"], *merged}
    listed = auth_client.get("/api/triage", params={"repo": "OWASP/NodeGoat"}).json()
    assert len(listed) == 1 and listed[0]["rule_id"] == "B602" and listed[0]["file"] == "app.py"   # shown once, not twice


def test_decision_survives_a_scan_where_the_primary_tool_is_missing(mem_db, sample_repo, fake_clone):
    """Scan 1 merges Bandit+Semgrep. Scan 2 only has Semgrep, whose finding has a different fingerprint,
    but the earlier decision recorded both, so it still matches."""
    from app.config import Settings
    repo = parse_github_url(URL)
    st = Settings(database_url="sqlite:///:memory:", semgrep_configs=[LOCAL_RULES], analyzer_timeout_seconds=180)
    db = get_sessionmaker()()

    def run(analyzers):
        scan_row = crud.create_scan(db, crud.get_or_create_repository(db, repo))
        sid = scan_row.id
        run_scan(sid, repo, settings=st, clone_fn=fake_clone(sample_repo), analyzers=analyzers)
        db.expire_all()
        return crud.get_scan(db, sid)

    s1 = run([BanditAnalyzer(), SemgrepAnalyzer()])
    merged = next(f for f in crud.all_findings(db, s1.id) if f.corroboration and f.rule_id == "B602")
    crud.set_triage(db, s1, merged, status="false_positive", reason=REASON, username="analyst")

    s2 = run([SemgrepAnalyzer()])
    sg = next(f for f in crud.all_findings(db, s2.id) if f.rule_id.endswith("subprocess-shell-true"))
    assert sg.fingerprint in merged.merged_fingerprints and sg.fingerprint != merged.fingerprint
    assert sg.triage_decision_id is not None and s2.suppressed_count == 1


# ------------------------------------------------------------------ recompute internals
def test_recompute_prefers_the_newest_decision_and_ignores_revoked_and_expired(mem_db, sample_repo, fake_clone):
    from app.config import Settings
    repo = parse_github_url(URL)
    db = get_sessionmaker()()
    sid = crud.create_scan(db, crud.get_or_create_repository(db, repo)).id
    run_scan(sid, repo, settings=Settings(database_url="sqlite:///:memory:"), clone_fn=fake_clone(sample_repo),
             analyzers=[BanditAnalyzer()])
    db.expire_all()
    s = crud.get_scan(db, sid)
    target = next(f for f in crud.all_findings(db, sid) if f.rule_id == "B608")
    other = next(f for f in crud.all_findings(db, sid) if f.rule_id == "B324")
    crud.set_triage(db, s, target, status="false_positive", reason=REASON, username="a")
    crud.set_triage(db, s, other, status="accepted_risk", reason=REASON, username="a",
                    expires_at=utcnow() - timedelta(seconds=1))                          # already expired when created
    db.expire_all()
    s = crud.get_scan(db, sid)
    assert s.suppressed_count == 1                                                        # only the live one counts
    assert crud.revoke_triage(db, s, target, username="b") == 1
    db.expire_all()
    assert crud.get_scan(db, sid).suppressed_count == 0
    assert crud.revoke_triage(db, s, target, username="b") == 0                           # idempotent


def test_scan_of_a_repository_without_decisions_is_untouched(mem_db, sample_repo, fake_clone):
    from app.config import Settings
    repo = parse_github_url(URL)
    db = get_sessionmaker()()
    sid = crud.create_scan(db, crud.get_or_create_repository(db, repo)).id
    run_scan(sid, repo, settings=Settings(database_url="sqlite:///:memory:"), clone_fn=fake_clone(sample_repo),
             analyzers=[BanditAnalyzer()])
    db.expire_all()
    s = crud.get_scan(db, sid)
    assert s.score == s.raw_score and s.suppressed_count == 0 and s.triage_computed_at is not None


def test_old_database_gets_the_triage_columns(tmp_path):
    """A DB created before triage/policy existed is upgraded in place (new columns + new tables)."""
    import sqlite3
    if sqlite3.sqlite_version_info < (3, 35):
        pytest.skip("needs ALTER TABLE ... DROP COLUMN (SQLite 3.35+)")
    from sqlalchemy import inspect, text
    from app.db.session import ensure_columns, init_engine
    engine = init_engine(f"sqlite:///{tmp_path}/legacy2.db")
    with engine.begin() as conn:
        for col in ("raw_score", "suppressed_count", "triage_computed_at", "policy"):
            conn.execute(text(f"ALTER TABLE scans DROP COLUMN {col}"))
        for col in ("triage_decision_id", "trace", "corroboration", "merged_fingerprints"):
            conn.execute(text(f"DROP INDEX IF EXISTS ix_findings_{col}")) if col == "triage_decision_id" else None
            conn.execute(text(f"ALTER TABLE findings DROP COLUMN {col}"))
    added = ensure_columns(engine)
    assert {"scans.raw_score", "scans.suppressed_count", "scans.policy", "findings.triage_decision_id",
            "findings.trace"} <= set(added)
    cols = {c["name"] for c in inspect(engine).get_columns("scans")}
    assert {"raw_score", "suppressed_count", "triage_computed_at", "policy"} <= cols
    engine.dispose()


# ------------------------------------------------------------------ exports, history, compare
def test_exports_carry_triage_and_the_pdf_omits_suppressed(monkeypatch, auth_client):
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    monkeypatch.setattr(rl_config, "useA85", 0)
    sid = scan_as(auth_client)
    f = finding(auth_client, sid, "B608")
    triage(auth_client, sid, f["id"], reason='=HYPERLINK("http://evil.example","x") reviewed')
    triage(auth_client, sid, finding(auth_client, sid, "B602")["id"], "accepted_risk", "Accepted until the rewrite ships.")
    total_all = scan(auth_client, sid)["total_findings"]

    doc = auth_client.get(f"/api/scans/{sid}/report.json").json()
    assert len(doc["findings"]) == total_all and doc["scan"]["suppressed_count"] == 2
    by_rule = {x["rule_id"]: x for x in doc["findings"]}
    assert by_rule["B608"]["triage"]["status"] == "false_positive" and by_rule["B324"]["triage"] is None
    assert sum(doc["summary"]["severity_counts"].values()) == total_all - 2

    rows = list(csv.DictReader(io.StringIO(auth_client.get(f"/api/scans/{sid}/report.csv").content.decode("utf-8-sig"))))
    assert len(rows) == total_all
    hit = next(r for r in rows if r["rule_id"] == "B608")
    assert hit["triage_status"] == "false_positive" and hit["triage_by"] == "analyst"
    assert hit["triage_reason"].startswith("'=HYPERLINK")                                 # formula injection neutralised
    assert next(r for r in rows if r["rule_id"] == "B324")["triage_status"] == ""

    pdf = auth_client.get(f"/api/scans/{sid}/report.pdf").content
    assert b"marked false positive or accepted risk" in pdf and b"Before triage" in pdf


def test_history_and_compare_show_triage(auth_client):
    a = scan_as(auth_client)
    b = auth_client.post("/api/scans", json={"url": URL}, headers=CSRF).json()["id"]
    triage(auth_client, b, finding(auth_client, b, "B608")["id"])
    items = {s["id"]: s for s in auth_client.get("/api/scans").json()["items"]}
    assert items[a]["suppressed_count"] == items[b]["suppressed_count"] == 1
    c = auth_client.get("/api/compare", params={"base": a, "target": b}).json()
    triaged = [f for f in c["unchanged"] if f["rule_id"] == "B608"]
    assert triaged and triaged[0]["triage"]["status"] == "false_positive"
    assert c["unchanged_count"] == scan(auth_client, b)["total_findings"]                 # compare ignores triage for counting


def test_openapi_documents_triage(idle_client):
    spec = idle_client.get("/openapi.json").json()
    assert "post" in spec["paths"]["/api/scans/{scan_id}/findings/{finding_id}/triage"]
    assert "delete" in spec["paths"]["/api/scans/{scan_id}/findings/{finding_id}/triage"]
    assert "/api/triage" in spec["paths"]

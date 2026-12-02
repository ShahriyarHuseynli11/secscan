import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import create_app
from app.api.limiter import limiter
from tests.conftest import api_settings

URL = "https://github.com/OWASP/NodeGoat"


def start(client, url=URL):
    r = client.post("/api/scans", json={"url": url})
    assert r.status_code == 202, r.text
    return r.json()


# ------------------------------------------------------------------ basics / docs / headers
def test_health_and_docs(idle_client):
    assert idle_client.get("/api/health").json() == {"status": "ok", "version": "1.0.0"}
    assert idle_client.get("/docs").status_code == 200
    spec = idle_client.get("/openapi.json").json()
    assert "/api/scans" in spec["paths"] and "post" in spec["paths"]["/api/scans"]
    assert "/api/scans/{scan_id}/findings" in spec["paths"]
    assert "/api/scans/{scan_id}/report.{fmt}" in spec["paths"]
    assert "/api/compare" in spec["paths"]


def test_security_headers(idle_client):
    h = idle_client.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer" and "default-src 'self'" in h["content-security-policy"]
    assert "content-security-policy" not in idle_client.get("/docs").headers   # Swagger UI needs CDN assets


def test_cors_allows_only_configured_origins(idle_client):
    ok = idle_client.options("/api/scans", headers={"Origin": "http://localhost:5173",
                                                    "Access-Control-Request-Method": "POST"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = idle_client.options("/api/scans", headers={"Origin": "https://evil.example",
                                                     "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers


# ------------------------------------------------------------------ POST /api/scans validation
@pytest.mark.parametrize("url", [
    "http://github.com/OWASP/NodeGoat", "https://gitlab.com/a/b", "https://github.com.evil.com/a/b",
    "https://github.com@evil.com/a/b", "file:///etc/passwd", "git@github.com:a/b.git",
    "https://169.254.169.254/latest/meta-data", "https://127.0.0.1/a/b", "https://localhost:8000/a/b",
    "https://github.com/a/b/tree/main", "https://github.com/a", "https://github.com/a/--upload-pack=x",
    "https://github.com/a/b;rm -rf /", "https://github.com/a/b$(id)", "", "   ", "not a url",
])
def test_rejected_urls_never_reach_the_scanner(idle_client, url):
    r = idle_client.post("/api/scans", json={"url": url})
    assert r.status_code == 400 and "detail" in r.json()
    assert idle_client.calls == []                       # no background job
    assert idle_client.get("/api/scans").json()["total"] == 0  # nothing stored


@pytest.mark.parametrize("body", [{}, {"url": 123}, {"url": None}, {"url": "x" * 301}, "plain text", []])
def test_malformed_bodies_are_422(idle_client, body):
    r = idle_client.post("/api/scans", json=body) if not isinstance(body, str) else \
        idle_client.post("/api/scans", content=body, headers={"content-type": "application/json"})
    assert r.status_code == 422


def test_valid_url_creates_queued_scan_and_background_job(idle_client):
    scan = start(idle_client, "  https://github.com/owasp/nodegoat.git/ ")
    assert scan["status"] == "queued" and scan["repository"]["full_name"] == "owasp/nodegoat"
    assert scan["repository"]["url"] == "https://github.com/owasp/nodegoat"
    (scan_id, parsed), = idle_client.calls
    assert scan_id == scan["id"] and parsed.clone_url == "https://github.com/owasp/nodegoat.git"


def test_duplicate_active_scan_is_reused(idle_client):
    a, b = start(idle_client), start(idle_client, "https://github.com/OWASP/NODEGOAT")
    assert a["id"] == b["id"] and len(idle_client.calls) == 1


def test_queue_full_returns_503(monkeypatch, idle_client):
    monkeypatch.setenv("SECSCAN_MAX_QUEUED_SCANS", "2")
    get_settings.cache_clear()
    start(idle_client, "https://github.com/a/one")
    start(idle_client, "https://github.com/a/two")
    r = idle_client.post("/api/scans", json={"url": "https://github.com/a/three"})
    assert r.status_code == 503 and "busy" in r.json()["detail"]


def test_rate_limit_on_scan_endpoint(monkeypatch, idle_client):
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_SCAN", "3/minute")
    get_settings.cache_clear()
    limiter.reset()
    codes = [idle_client.post("/api/scans", json={"url": f"https://github.com/a/r{i}"}).status_code for i in range(5)]
    assert codes == [202, 202, 202, 429, 429]
    r = idle_client.post("/api/scans", json={"url": URL})
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert idle_client.get("/api/health").status_code == 200   # other endpoints unaffected


# ------------------------------------------------------------------ full flow
def test_full_scan_flow(client):
    created = start(client)
    # the background task already ran (TestClient executes it before returning)
    scan = client.get(f"/api/scans/{created['id']}").json()
    assert scan["status"] == "completed", scan
    assert scan["files_scanned"] == 3 and scan["languages"]["Python"] == 1
    assert scan["commit_sha"] == "abc1234def5678" and scan["branch"] == "main"
    assert scan["total_findings"] == 16 and scan["counts"]["critical"] >= 3        # 18 reported, 2 merged by correlation
    assert scan["score"] is not None and scan["grade"] in {"C", "D", "F"}
    assert {a["tool"]: a["status"] for a in scan["analyzers"]} == {
        "bandit": "ok", "semgrep": "ok", "secrets": "ok", "osv": "ok", "correlation": "ok"}
    assert scan["created_at"].endswith("Z") or "+00:00" in scan["created_at"]   # tz-aware for the UI
    assert scan["duration_seconds"] is not None


def test_summary_endpoint(client):
    sid = start(client)["id"]
    s = client.get(f"/api/scans/{sid}/summary").json()
    assert sum(s["severity_counts"].values()) == 16
    assert set(s["tool_counts"]) == {"bandit", "semgrep", "secrets", "osv"}
    assert s["top_files"][0]["count"] >= s["top_files"][-1]["count"]
    assert any(c["cwe"] == "CWE-78" for c in s["cwe_breakdown"])
    assert any(o["owasp"] and o["owasp"].startswith("A03") for o in s["owasp_breakdown"])
    assert s["scan"]["id"] == sid


def test_findings_list_filter_sort_paginate(client):
    sid = start(client)["id"]
    base = f"/api/scans/{sid}/findings"
    page = client.get(base, params={"limit": 5}).json()
    assert page["total"] == 16 and len(page["items"]) == 5 and page["items"][0]["severity"] == "CRITICAL"

    crit = client.get(base, params={"severity": "critical"}).json()
    assert crit["total"] >= 3 and {f["severity"] for f in crit["items"]} == {"CRITICAL"}
    both = client.get(base, params=[("severity", "CRITICAL"), ("severity", "HIGH")]).json()
    comma = client.get(base, params={"severity": "CRITICAL,HIGH"}).json()
    assert both["total"] == comma["total"] > crit["total"]

    assert client.get(base, params={"tool": "semgrep"}).json()["total"] == 2        # its subprocess finding merged into Bandit's
    assert client.get(base, params={"tool": "osv"}).json()["total"] == 2
    assert client.get(base, params={"file": "server.js"}).json()["total"] == 3   # 2 semgrep + 1 secret
    assert client.get(base, params={"cwe": "CWE-78"}).json()["total"] >= 2
    assert client.get(base, params={"owasp": "A06"}).json()["total"] == 2        # dependencies
    assert client.get(base, params={"q": "pickle"}).json()["total"] >= 1

    asc = client.get(base, params={"sort_by": "file", "sort_dir": "asc", "limit": 100}).json()["items"]
    assert [f["file"] for f in asc] == sorted(f["file"] for f in asc)
    p1 = client.get(base, params={"limit": 10, "offset": 0}).json()["items"]
    p2 = client.get(base, params={"limit": 10, "offset": 10}).json()["items"]
    assert len(p2) == 6 and not {f["id"] for f in p1} & {f["id"] for f in p2}


@pytest.mark.parametrize("params", [
    {"severity": "SEVERE"}, {"tool": "nmap"}, {"sort_by": "password"}, {"sort_dir": "sideways"},
    {"limit": 0}, {"limit": 501}, {"offset": -1}, {"q": "x" * 201},
])
def test_findings_param_validation(client, params):
    sid = start(client)["id"]
    assert client.get(f"/api/scans/{sid}/findings", params=params).status_code == 422


def test_sql_injection_attempts_in_filters(client):
    sid = start(client)["id"]
    short, long_ = "' OR 1=1--", "' OR 1=1; DROP TABLE findings;--"
    for key, payload in (("file", long_), ("cwe", short), ("owasp", long_), ("q", long_)):
        r = client.get(f"/api/scans/{sid}/findings", params={key: payload})
        assert r.status_code == 200 and r.json()["total"] == 0, key
    # over-long values are rejected by validation before they get anywhere near the database
    assert client.get(f"/api/scans/{sid}/findings", params={"cwe": long_}).status_code == 422
    assert client.get(f"/api/scans/{sid}/findings").json()["total"] == 16   # tables intact


def test_finding_detail_has_snippet_and_fix_advice(client):
    sid = start(client)["id"]
    items = client.get(f"/api/scans/{sid}/findings", params={"tool": "bandit", "q": "shell"}).json()["items"]
    f = client.get(f"/api/scans/{sid}/findings/{items[0]['id']}").json()
    assert "shell=True" in f["code_snippet"] and f["snippet_start_line"] <= f["line"]
    assert f["cwe"] == "CWE-78" and f["owasp"].startswith("A03") and f["remediation"]
    assert f["scan_id"] == sid and f["fingerprint"]


def test_404s(client):
    sid = start(client)["id"]
    assert client.get("/api/scans/999").status_code == 404
    assert client.get("/api/scans/999/summary").status_code == 404
    assert client.get("/api/scans/999/findings").status_code == 404
    assert client.get(f"/api/scans/{sid}/findings/99999").status_code == 404
    assert client.get("/api/scans/abc").status_code == 422


def test_finding_cannot_be_read_through_another_scan(client):
    a = start(client)["id"]
    fid = client.get(f"/api/scans/{a}/findings").json()["items"][0]["id"]
    b = start(client, "https://github.com/other/repo")["id"]
    assert client.get(f"/api/scans/{b}/findings/{fid}").status_code == 404


def test_history_and_repositories(client):
    s1 = start(client)
    s2 = start(client)                                     # second scan of the same repo
    other = start(client, "https://github.com/other/repo")
    hist = client.get("/api/scans").json()
    assert hist["total"] == 3 and [s["id"] for s in hist["items"]] == [other["id"], s2["id"], s1["id"]]
    mine = client.get("/api/scans", params={"repo": "OWASP/NodeGoat"}).json()
    assert mine["total"] == 2
    assert client.get("/api/scans", params={"repo": "bad repo!"}).status_code == 422
    repos = {r["full_name"]: r for r in client.get("/api/repositories").json()}
    assert repos["OWASP/NodeGoat"]["scan_count"] == 2 and repos["OWASP/NodeGoat"]["latest_scan_id"] == s2["id"]
    assert client.get("/api/scans", params={"limit": 1, "offset": 1}).json()["items"][0]["id"] == s2["id"]


# ------------------------------------------------------------------ failures surface cleanly
def test_failed_scan_is_visible_with_friendly_error(monkeypatch, idle_client):
    from app.db import crud
    from app.db.session import session_scope
    scan = start(idle_client)
    with session_scope() as db:
        crud.mark_scan_failed(db, scan["id"], "Repository not found, or it is private.")
    got = idle_client.get(f"/api/scans/{scan['id']}").json()
    assert got["status"] == "failed" and "private" in got["error"] and got["grade"] is None
    # a failed scan no longer blocks a new one for the same repo
    again = start(idle_client)
    assert again["id"] != scan["id"]


# ------------------------------------------------------------------ comparison
def test_compare_two_scans_detects_new_fixed_unchanged(client):
    first = start(client)
    app_py = client.state_["source"] / "app.py"
    text = app_py.read_text()
    text = text.replace("requests.get(url, verify=False)", "requests.get(url, timeout=5)")   # fixes B501+B113
    text = '"""padding so every line number shifts"""\n\n\n' + text + "\n\ndef calc(x):\n    return eval(x)\n"  # new B307
    app_py.write_text(text)
    second = start(client)
    assert second["id"] != first["id"]

    c = client.get("/api/compare", params={"base": first["id"], "target": second["id"]}).json()
    new_rules = {f["rule_id"] for f in c["new"]}
    fixed_rules = {f["rule_id"] for f in c["fixed"]}
    assert "B307" in new_rules
    assert {"B501", "B113"} <= fixed_rules
    assert c["fixed_count"] == 2 and c["new_count"] >= 1
    unchanged_rules = {f["rule_id"] for f in c["unchanged"]}
    assert {"B602", "B608", "B324", "B201"} <= unchanged_rules       # moved lines are NOT reported as changed
    assert c["new_count"] + c["unchanged_count"] == c["target"]["total_findings"]
    assert c["fixed_count"] + c["unchanged_count"] == c["base"]["total_findings"]
    assert c["score_delta"] == c["target"]["score"] - c["base"]["score"] > 0          # fixing issues raises the score
    assert c["counts_delta"] == {"critical": -1, "high": 0, "medium": 0, "low": 0}   # B501 gone; B113 swapped for B307
    assert [f["severity"] for f in c["new"]] == ["MEDIUM"] and "CRITICAL" in {f["severity"] for f in c["fixed"]}
    assert c["base"]["id"] == first["id"] and c["target"]["id"] == second["id"]


def test_compare_identical_scans_has_no_changes(client):
    a, b = start(client), start(client)
    c = client.get("/api/compare", params={"base": a["id"], "target": b["id"]}).json()
    assert c["new_count"] == 0 and c["fixed_count"] == 0 and c["unchanged_count"] == 16 and c["score_delta"] == 0


def test_compare_validation(client, idle_client):
    a, b = start(client), start(client, "https://github.com/other/repo")
    assert client.get("/api/compare", params={"base": a["id"], "target": a["id"]}).status_code == 400
    assert client.get("/api/compare", params={"base": a["id"], "target": b["id"]}).status_code == 400  # different repos
    assert client.get("/api/compare", params={"base": a["id"], "target": 999}).status_code == 404
    assert client.get("/api/compare", params={"base": a["id"]}).status_code == 422


def test_compare_requires_completed_scans(idle_client):
    a = start(idle_client)
    from app.db import crud
    from app.db.session import session_scope
    with session_scope() as db:
        crud.mark_scan_failed(db, a["id"], "x")
    b = start(idle_client)       # queued
    assert idle_client.get("/api/compare", params={"base": a["id"], "target": b["id"]}).status_code == 409


# ------------------------------------------------------------------ single-page app hosting
def test_spa_hosting_and_path_traversal(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html>SPA-INDEX</html>")
    (dist / "assets" / "app.js").write_text("console.log('hi')")
    (dist / "favicon.svg").write_text("<svg/>")
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    app = create_app(api_settings(frontend_dist=str(dist)))
    with TestClient(app) as c:
        assert "SPA-INDEX" in c.get("/").text
        assert "SPA-INDEX" in c.get("/scans/12/findings").text          # client-side route -> index
        assert c.get("/assets/app.js").text == "console.log('hi')"
        assert c.get("/favicon.svg").text == "<svg/>"
        for evil in ("/..%2fsecret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt"):
            assert "TOP-SECRET" not in c.get(evil).text
        r = c.get("/api/does-not-exist")
        assert r.status_code == 404 and r.json() == {"detail": "Not found."}
        assert c.get("/docs").status_code == 200 and c.get("/api/health").status_code == 200


# ------------------------------------------------------------------ confidence + context tag filters
def _all(client, sid, **params):
    return client.get(f"/api/scans/{sid}/findings", params={"limit": 500, **params}).json()


def test_findings_expose_confidence_and_tags(client):
    sid = start(client)["id"]
    items = _all(client, sid)["items"]
    assert all("tags" in f and isinstance(f["tags"], list) for f in items)
    by_rule = {f["rule_id"]: f for f in items}
    assert by_rule["B404"]["tags"] == ["import-only"] and by_rule["B404"]["confidence"] == "LOW"   # import rule, capped
    assert by_rule["B403"]["tags"] == ["import-only"] and by_rule["B403"]["confidence"] == "LOW"
    assert by_rule["B602"]["tags"] == ["corroborated"] and by_rule["B602"]["confidence"] == "HIGH"  # real call; Semgrep agrees
    assert by_rule["B602"]["corroboration"][0]["tool"] == "semgrep"
    lodash = by_rule["GHSA-p6mc-m468-83gw"]
    assert lodash["tags"] == ["unpinned-range"] and lodash["confidence"] == "MEDIUM"                 # HIGH -> one step down
    assert by_rule["PYSEC-2021-142"]["confidence"] == "HIGH"                                         # pinned: untouched


def test_min_confidence_filter_via_api(client):
    sid = start(client)["id"]
    everything = _all(client, sid, min_confidence="LOW")
    medium_up = _all(client, sid, min_confidence="MEDIUM")
    high_only = _all(client, sid, min_confidence="HIGH")
    assert everything["total"] == 16                                  # nothing is hidden unless asked
    assert everything["total"] > medium_up["total"] > high_only["total"] > 0
    assert all(f["confidence"] != "LOW" for f in medium_up["items"])
    assert all(f["confidence"] == "HIGH" for f in high_only["items"])
    hidden = {f["rule_id"] for f in everything["items"]} - {f["rule_id"] for f in medium_up["items"]}
    assert {"B403", "B404"} <= hidden                                 # the import-only findings
    assert _all(client, sid)["total"] == 16                            # default: unfiltered


def test_tag_filter_via_api(client):
    sid = start(client)["id"]
    imp = _all(client, sid, tag="import-only")
    assert {f["rule_id"] for f in imp["items"]} == {"B403", "B404"} and imp["total"] == 2
    rng = _all(client, sid, tag="unpinned-range")
    assert [f["rule_id"] for f in rng["items"]] == ["GHSA-p6mc-m468-83gw"]
    assert _all(client, sid, tag="dev-dependency")["total"] == 0
    assert _all(client, sid, tag="Import-Only")["total"] == 2          # case-insensitive
    both = _all(client, sid, tag="import-only", min_confidence="MEDIUM")
    assert both["total"] == 0                                           # filters combine with AND


@pytest.mark.parametrize("params", [{"min_confidence": "SOMETIMES"}, {"min_confidence": "medium"}, {"tag": "not-a-tag"},
                                    {"tag": "x" * 31}, {"tag": "'; DROP TABLE findings;--"}])
def test_confidence_and_tag_validation(client, params):
    sid = start(client)["id"]
    assert client.get(f"/api/scans/{sid}/findings", params=params).status_code == 422
    assert client.get(f"/api/scans/{sid}/findings").json()["total"] == 16


def test_openapi_documents_new_parameters(idle_client):
    params = {p["name"] for p in idle_client.get("/openapi.json").json()["paths"]["/api/scans/{scan_id}/findings"]["get"]["parameters"]}
    assert {"min_confidence", "tag"} <= params

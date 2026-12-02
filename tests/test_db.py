from datetime import timezone

import pytest
from sqlalchemy import func, select, text

from app.core.url_validator import parse_github_url
from app.db import crud
from app.db.models import Finding, Repository, Scan, ScanStatus
from app.db.session import build_engine, init_engine, session_scope, get_sessionmaker
from app.normalizer.schema import NormalizedFinding, Severity, Tool


@pytest.fixture
def db():
    init_engine("sqlite:///:memory:")
    session = get_sessionmaker()()
    yield session
    session.close()


def mk(rule="R1", sev=Severity.HIGH, file="a.py", line=1, tool=Tool.BANDIT, cwe="CWE-89", owasp="A03:2021 - Injection",
       title="t", desc="d", snippet="code"):
    return NormalizedFinding(tool=tool, rule_id=rule, severity=sev, file=file, line=line, cwe=cwe, owasp=owasp,
                             title=title, description=desc, code_snippet=snippet)


def save(db, scan, findings, score=50):
    crud.save_results(db, scan.id, findings, files_scanned=3, total_lines=100, size_bytes=1234,
                      languages={"Python": 3}, analyzer_results=[{"tool": "bandit", "status": "ok"}], score=score)


@pytest.fixture
def scan_with_findings(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/OWASP/NodeGoat"))
    scan = crud.create_scan(db, repo)
    findings = [
        mk("B602", Severity.CRITICAL, "app.py", 17, Tool.BANDIT, "CWE-78"),
        mk("sg.xss", Severity.HIGH, "views/a.js", 5, Tool.SEMGREP, "CWE-79"),
        mk("sg.sqli", Severity.HIGH, "views/b.js", 9, Tool.SEMGREP, "CWE-89"),
        mk("B105", Severity.LOW, "app.py", 11, Tool.BANDIT, "CWE-259", "A07:2021 - Identification and Authentication Failures"),
        mk("pw", Severity.MEDIUM, "app.py", 30, Tool.SECRETS, "CWE-798", "A07:2021 - Identification and Authentication Failures"),
        mk("nocwe", Severity.LOW, "x_y%z.py", 2, Tool.BANDIT, None, None, title="100% sure_thing"),
    ]
    save(db, scan, findings, score=61)
    return scan


def test_repository_get_or_create_is_case_insensitive_and_idempotent(db):
    a = crud.get_or_create_repository(db, parse_github_url("https://github.com/OWASP/NodeGoat"))
    b = crud.get_or_create_repository(db, parse_github_url("https://github.com/owasp/nodegoat.git"))
    assert a.id == b.id
    assert db.scalar(select(func.count(Repository.id))) == 1
    assert a.full_name == "OWASP/NodeGoat" and a.url == "https://github.com/OWASP/NodeGoat"
    assert crud.get_repository_by_key(db, "OWASP/NODEGOAT").id == a.id


def test_scan_lifecycle_and_counts(db, scan_with_findings):
    scan = crud.get_scan(db, scan_with_findings.id)
    assert scan.status == ScanStatus.COMPLETED.value
    assert (scan.critical_count, scan.high_count, scan.medium_count, scan.low_count) == (1, 2, 1, 2)
    assert scan.total_findings == 6 and scan.score == 61
    assert scan.languages == {"Python": 3} and scan.analyzer_results[0]["tool"] == "bandit"
    assert scan.repository.last_scanned_at is not None and scan.finished_at is not None


def test_datetimes_are_timezone_aware_utc(db, scan_with_findings):
    scan = crud.get_scan(db, scan_with_findings.id)
    assert scan.created_at.tzinfo is not None
    assert scan.created_at.utcoffset().total_seconds() == 0
    assert scan.finished_at.tzinfo == timezone.utc


def test_default_sort_is_severity_desc_then_stable(db, scan_with_findings):
    items, total = crud.query_findings(db, scan_with_findings.id)
    assert total == 6
    assert [f.severity for f in items] == ["CRITICAL", "HIGH", "HIGH", "MEDIUM", "LOW", "LOW"]
    assert [f.file for f in items[1:3]] == ["views/a.js", "views/b.js"]  # tie-break by file


@pytest.mark.parametrize("sort_by,direction,first", [
    ("file", "asc", "app.py"), ("file", "desc", "x_y%z.py"), ("line", "asc", "x_y%z.py"),
    ("severity", "asc", "LOW"), ("tool", "asc", "bandit"), ("cwe", "desc", "CWE-89"),
])
def test_sorting(db, scan_with_findings, sort_by, direction, first):
    items, _ = crud.query_findings(db, scan_with_findings.id, sort_by=sort_by, sort_dir=direction)
    top = items[0]
    assert first in (top.file, top.severity, top.tool, top.cwe)


def test_unknown_sort_column_falls_back_safely(db, scan_with_findings):
    items, total = crud.query_findings(db, scan_with_findings.id, sort_by="id; DROP TABLE findings;--")
    assert total == 6 and items[0].severity == "CRITICAL"
    assert db.scalar(select(func.count(Finding.id))) == 6


def test_filters(db, scan_with_findings):
    sid = scan_with_findings.id
    q = lambda **kw: crud.query_findings(db, sid, crud.FindingFilters(**kw))
    assert q(severity=["high"])[1] == 2
    assert q(severity=["CRITICAL", "LOW"])[1] == 3
    assert q(tool=["semgrep"])[1] == 2
    assert q(tool=["bandit", "secrets"])[1] == 4
    assert q(file="views/")[1] == 2
    assert q(cwe="cwe-89")[1] == 1
    assert q(cwe="none")[1] == 1
    assert q(owasp="A03")[1] == 3
    assert q(owasp="A07")[1] == 2
    assert q(owasp="none")[1] == 1
    assert q(severity=["HIGH"], tool=["semgrep"], file="a.js")[1] == 1  # filters combine with AND
    assert q(q="nocwe")[1] == 1


def test_like_wildcards_are_escaped(db, scan_with_findings):
    sid = scan_with_findings.id
    assert crud.query_findings(db, sid, crud.FindingFilters(file="%"))[1] == 1       # literal '%'
    assert crud.query_findings(db, sid, crud.FindingFilters(file="_"))[1] == 1       # literal '_'
    assert crud.query_findings(db, sid, crud.FindingFilters(q="100%"))[1] == 1
    assert crud.query_findings(db, sid, crud.FindingFilters(q="sure_thing"))[1] == 1
    assert crud.query_findings(db, sid, crud.FindingFilters(q="\\"))[1] == 0


@pytest.mark.parametrize("payload", ["' OR '1'='1", "'; DROP TABLE findings;--", "\" OR 1=1 --", "%' UNION SELECT 1--"])
def test_sql_injection_strings_are_inert(db, scan_with_findings, payload):
    sid = scan_with_findings.id
    flt = crud.FindingFilters(severity=[payload], tool=[payload], file=payload, cwe=payload, owasp=payload, q=payload)
    assert crud.query_findings(db, sid, flt)[1] == 0
    for field in ("file", "q", "cwe", "owasp"):
        assert crud.query_findings(db, sid, crud.FindingFilters(**{field: payload}))[1] == 0
    assert db.scalar(select(func.count(Finding.id))) == 6


def test_pagination_bounds(db, scan_with_findings):
    sid = scan_with_findings.id
    page1, total = crud.query_findings(db, sid, limit=4, offset=0)
    page2, _ = crud.query_findings(db, sid, limit=4, offset=4)
    assert total == 6 and len(page1) == 4 and len(page2) == 2
    assert not {f.id for f in page1} & {f.id for f in page2}
    assert len(crud.query_findings(db, sid, limit=10**6)[0]) == 6   # clamped, not an error
    assert len(crud.query_findings(db, sid, limit=0)[0]) == 1       # minimum 1
    assert crud.query_findings(db, sid, offset=-5)[1] == 6


def test_get_finding_is_scoped_to_scan(db, scan_with_findings):
    sid = scan_with_findings.id
    f = crud.all_findings(db, sid)[0]
    assert crud.get_finding(db, sid, f.id).rule_id == f.rule_id
    assert crud.get_finding(db, sid + 99, f.id) is None  # can't read another scan's finding by id


def test_aggregates(db, scan_with_findings):
    agg = crud.aggregate_scan(db, scan_with_findings.id)
    assert agg["severity_counts"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 2}
    assert agg["tool_counts"] == {"bandit": 3, "semgrep": 2, "secrets": 1}
    top = agg["top_files"][0]
    assert top["file"] == "app.py" and top["count"] == 3
    assert (top["critical"], top["low"], top["medium"]) == (1, 1, 1)
    cwes = {c["cwe"]: c["count"] for c in agg["cwe_breakdown"]}
    assert cwes["CWE-78"] == 1 and cwes[None] == 1
    owasp = {o["owasp"]: o["count"] for o in agg["owasp_breakdown"]}
    assert owasp["A03:2021 - Injection"] == 3 and owasp[None] == 1


def test_aggregates_empty_scan(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/b"))
    scan = crud.create_scan(db, repo)
    save(db, scan, [], score=100)
    agg = crud.aggregate_scan(db, scan.id)
    assert agg["severity_counts"] == {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    assert agg["top_files"] == [] and agg["cwe_breakdown"] == []


def test_bulk_insert_many_findings(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/big"))
    scan = crud.create_scan(db, repo)
    save(db, scan, [mk(f"R{i}", file=f"f{i % 50}.py", line=i) for i in range(1300)])
    assert crud.get_scan(db, scan.id).total_findings == 1300
    assert crud.query_findings(db, scan.id)[1] == 1300


def test_list_scans_and_repositories(db, scan_with_findings):
    repo2 = crud.get_or_create_repository(db, parse_github_url("https://github.com/x/y"))
    s2 = crud.create_scan(db, repo2)
    s3 = crud.create_scan(db, crud.get_repository_by_key(db, "owasp/nodegoat"))
    scans, total = crud.list_scans(db)
    assert total == 3 and [s.id for s in scans] == [s3.id, s2.id, scan_with_findings.id]  # newest first
    only, n = crud.list_scans(db, repo_key="OWASP/NodeGoat")
    assert n == 2 and all(s.repository.key == "owasp/nodegoat" for s in only)
    repos = crud.list_repositories(db)
    by_name = {r["full_name"]: r for r in repos}
    assert by_name["OWASP/NodeGoat"]["scan_count"] == 2
    assert by_name["OWASP/NodeGoat"]["latest_scan_id"] == s3.id
    assert by_name["x/y"]["scan_count"] == 1 and by_name["x/y"]["latest_score"] is None


def test_active_scan_detection_and_interrupted_cleanup(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/b"))
    assert crud.find_active_scan(db, repo) is None
    s1 = crud.create_scan(db, repo)
    assert crud.find_active_scan(db, repo).id == s1.id
    crud.update_scan(db, s1.id, status=ScanStatus.CLONING.value)
    assert crud.find_active_scan(db, repo).id == s1.id

    done = crud.create_scan(db, repo)
    save(db, done, [])
    assert crud.fail_interrupted_scans(db) == 1
    db.expire_all()
    s1 = crud.get_scan(db, s1.id)
    assert s1.status == "failed" and "restart" in s1.error and s1.finished_at is not None
    assert crud.get_scan(db, done.id).status == "completed"   # completed scans untouched
    assert crud.find_active_scan(db, repo) is None


def test_mark_failed_truncates_message(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/b"))
    s = crud.create_scan(db, repo)
    crud.mark_scan_failed(db, s.id, "x" * 2000)
    db.expire_all()
    assert len(crud.get_scan(db, s.id).error) == 500


def test_delete_scan_cascades_to_findings(db, scan_with_findings):
    sid = scan_with_findings.id
    assert crud.delete_scan(db, sid) is True
    assert crud.get_scan(db, sid) is None
    assert db.scalar(select(func.count(Finding.id))) == 0
    assert crud.delete_scan(db, sid) is False


def test_sqlite_pragmas_and_file_db(tmp_path):
    engine = build_engine(f"sqlite:///{tmp_path}/sub/dir/test.db")   # parent dirs are created
    with engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert conn.execute(text("PRAGMA journal_mode")).scalar().lower() == "wal"
    engine.dispose()


def test_session_scope_rolls_back_on_error():
    init_engine("sqlite:///:memory:")
    with pytest.raises(RuntimeError):
        with session_scope() as s:
            s.add(Repository(key="a/b", owner="a", name="b", url="u"))
            s.flush()
            raise RuntimeError("boom")
    with session_scope() as s:
        assert s.scalar(select(func.count(Repository.id))) == 0


# ------------------------------------------------------------------ tags, confidence filters, migration
def mk_conf(rule, conf, tags=None, file="a.py"):
    f = mk(rule, Severity.MEDIUM, file=file)
    f.confidence, f.tags = conf, tags or []
    return f


@pytest.fixture
def scan_with_confidence(db):
    repo = crud.get_or_create_repository(db, parse_github_url("https://github.com/a/conf"))
    scan = crud.create_scan(db, repo)
    save(db, scan, [
        mk_conf("high", "HIGH"), mk_conf("med", "MEDIUM", ["unpinned-range"]), mk_conf("low", "LOW", ["dev-dependency"]),
        mk_conf("unknown", None), mk_conf("lowtest", "LOW", ["test-code", "unpinned-range"], file="tests/x.py"),
    ])
    return scan


def test_tags_roundtrip(db, scan_with_confidence):
    rows = {f.rule_id: f for f in crud.all_findings(db, scan_with_confidence.id)}
    assert rows["low"].tags == ["dev-dependency"] and rows["high"].tags == []
    assert rows["lowtest"].tags == ["test-code", "unpinned-range"]


@pytest.mark.parametrize("minimum,expected", [
    ("LOW", {"high", "med", "low", "unknown", "lowtest"}),
    ("MEDIUM", {"high", "med", "unknown"}),         # unknown confidence is not treated as low
    ("HIGH", {"high"}),
    ("medium", {"high", "med", "unknown"}),         # case-insensitive
])
def test_min_confidence_filter(db, scan_with_confidence, minimum, expected):
    items, total = crud.query_findings(db, scan_with_confidence.id, crud.FindingFilters(min_confidence=minimum))
    assert {f.rule_id for f in items} == expected and total == len(expected)


@pytest.mark.parametrize("tag,expected", [
    ("dev-dependency", {"low"}), ("unpinned-range", {"med", "lowtest"}), ("test-code", {"lowtest"}),
    ("import-only", set()), ("Dev-Dependency", {"low"}),
])
def test_tag_filter(db, scan_with_confidence, tag, expected):
    items, _ = crud.query_findings(db, scan_with_confidence.id, crud.FindingFilters(tag=tag))
    assert {f.rule_id for f in items} == expected


@pytest.mark.parametrize("payload", ["%", "_", "' OR '1'='1", "dev-dependency\" OR \"", "\\"])
def test_tag_filter_is_injection_and_wildcard_safe(db, scan_with_confidence, payload):
    assert crud.query_findings(db, scan_with_confidence.id, crud.FindingFilters(tag=payload))[1] == 0
    assert db.scalar(select(func.count(Finding.id))) == 5


def test_filters_combine(db, scan_with_confidence):
    flt = crud.FindingFilters(min_confidence="MEDIUM", tag="unpinned-range")
    assert {f.rule_id for f in crud.query_findings(db, scan_with_confidence.id, flt)[0]} == {"med"}


def test_old_database_gets_the_new_column(tmp_path):
    """A DB file created before `tags` existed must keep working after upgrade (no manual migration)."""
    import sqlite3
    if sqlite3.sqlite_version_info < (3, 35):
        pytest.skip("needs ALTER TABLE ... DROP COLUMN (SQLite 3.35+) to simulate the old schema")
    url = f"sqlite:///{tmp_path}/legacy.db"
    engine = init_engine(url)
    with engine.begin() as conn:                              # simulate a pre-`tags` database
        conn.execute(text("ALTER TABLE findings DROP COLUMN tags"))
        conn.execute(text("INSERT INTO repositories (id, key, owner, name, url, created_at) VALUES (1, 'a/b', 'a', 'b', 'u', '2026-01-01')"))
        conn.execute(text("INSERT INTO scans (id, repository_id, status, created_at, files_scanned, total_lines, size_bytes, languages, analyzer_results, critical_count, high_count, medium_count, low_count, total_findings) VALUES (1, 1, 'completed', '2026-01-01', 0, 0, 0, '{}', '[]', 0, 0, 0, 0, 1)"))
        conn.execute(text("INSERT INTO findings (scan_id, tool, rule_id, severity, severity_rank, title, description, file, code_snippet, remediation, \"references\", fingerprint) VALUES (1, 'bandit', 'B1', 'LOW', 1, 't', 'd', 'a.py', '', '', '[]', 'fp')"))
    assert "tags" not in {c["name"] for c in __import__("sqlalchemy").inspect(engine).get_columns("findings")}

    engine = init_engine(url)                                 # "restart" with the new code
    session = get_sessionmaker()()
    row = crud.all_findings(session, 1)[0]
    assert row.rule_id == "B1" and row.tags == []             # old rows get the default
    assert crud.query_findings(session, 1, crud.FindingFilters(tag="test-code"))[1] == 0
    session.close()
    from app.db.session import ensure_columns
    assert ensure_columns(engine) == []                       # idempotent: nothing left to add
    engine.dispose()

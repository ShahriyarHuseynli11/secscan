"""Opt-in live test: scan the intentionally vulnerable OWASP NodeGoat app for real.

    SECSCAN_RUN_NETWORK_TESTS=1 pytest tests/test_live_nodegoat.py -s

It clones from GitHub, so it needs network access. Which analyzers can run depends on what the
machine can reach: Semgrep needs semgrep.dev (rulesets) and the dependency scan needs api.osv.dev.
The test always asserts what needs only GitHub access, and asserts the Semgrep / OSV results
only when those analyzers actually ran (their status is printed either way).
"""
import os

import pytest

from app.config import Settings
from app.core.pipeline import run_scan
from app.core.scoring import grade_for
from app.core.url_validator import parse_github_url
from app.db import crud
from app.db.session import get_sessionmaker

pytestmark = [
    pytest.mark.network,
    pytest.mark.skipif(os.environ.get("SECSCAN_RUN_NETWORK_TESTS") != "1",
                       reason="set SECSCAN_RUN_NETWORK_TESTS=1 to run live scans"),
]

NODEGOAT = parse_github_url("https://github.com/OWASP/NodeGoat")


def test_scan_owasp_nodegoat(mem_db, capsys):
    db = get_sessionmaker()()
    scan = crud.create_scan(db, crud.get_or_create_repository(db, NODEGOAT))
    run_scan(scan.id, NODEGOAT, settings=Settings(database_url="sqlite:///:memory:", clone_timeout_seconds=120))

    db.expire_all()  # the pipeline wrote through its own sessions; drop our cached copy
    scan = crud.get_scan(db, scan.id)
    assert scan.status == "completed", scan.error
    tools = {a["tool"]: a for a in scan.analyzer_results}
    with capsys.disabled():
        print(f"\nNodeGoat @ {str(scan.commit_sha)[:10]}: {scan.files_scanned} files, {scan.total_lines} lines, "
              f"score {scan.score} ({grade_for(scan.score)}), {scan.total_findings} findings")
        for name, a in tools.items():
            print(f"  {name:8} {a['status']:8} {a['findings']:4} findings  {a['message'] or ''}")

    # --- needs only GitHub ---------------------------------------------------------------
    assert scan.languages.get("JavaScript", 0) >= 20 and scan.files_scanned >= 50
    assert tools["bandit"]["status"] == "skipped"          # no Python in NodeGoat
    assert tools["secrets"]["status"] == "ok"
    findings = crud.all_findings(db, scan.id)
    # NodeGoat commits a TLS private key and demo credentials on purpose.
    assert any(f.rule_id == "private-key" and f.file.endswith("server.key") for f in findings)
    assert any(f.rule_id == "hardcoded-password" and f.file.endswith("db-reset.js") for f in findings)
    assert not any("Admin_123" in f.code_snippet + f.description for f in findings)   # redacted
    assert scan.score is not None and scan.score <= 79      # a committed private key is CRITICAL

    # --- only when those analyzers could reach their services ------------------------------
    if tools["semgrep"]["status"] == "ok":
        assert tools["semgrep"]["findings"] > 0, "Semgrep ran but found nothing in NodeGoat"
    if tools["osv"]["status"] == "ok":
        # NodeGoat's lockfile pins very old libraries (e.g. marked 0.3.5, express 4.16.4).
        assert tools["osv"]["findings"] > 0
        assert any(f.owasp and f.owasp.startswith("A06") for f in findings)

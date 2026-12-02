import json

import httpx
import pytest

from app.analyzers.base import AnalysisContext, AnalyzerError, AnalyzerSkipped
from app.analyzers.dependency_scan import (
    DependencyAnalyzer, OSVClient, clean_npm_version, collect_dependencies,
    parse_package_json, parse_package_lock, parse_requirements,
)
from app.config import Settings
from app.core.language_detect import detect_languages
from app.normalizer.schema import Severity

REQS = """\
# comment
Flask==0.12.2
PyYAML[extra]==5.3  # inline comment
Requests==2.19.0 ; python_version >= "3.6"
Jinja_2 === 2.10
numpy>=1.20
django~=3.2
-r other.txt
--hash=sha256:abc
git+https://github.com/x/y.git
"""


def test_parse_requirements_pins_only():
    deps = parse_requirements(REQS, "requirements.txt")
    assert [(d.name, d.version, d.line) for d in deps] == [
        ("flask", "0.12.2", 2), ("pyyaml", "5.3", 3), ("requests", "2.19.0", 4), ("jinja-2", "2.10", 5),
    ]
    assert all(d.ecosystem == "PyPI" and d.manifest == "requirements.txt" for d in deps)


@pytest.mark.parametrize(
    "spec,expected",
    [("4.17.1", "4.17.1"), ("^4.17.15", "4.17.15"), ("~5.2.0", "5.2.0"), (">=1.2.3 <2.0.0", "1.2.3"),
     ("1.0.0 || 2.0.0", "1.0.0"), ("1.2.3-beta.1", "1.2.3-beta.1"), ("v2.0.1", "2.0.1"),
     ("4.x", None), ("*", None), ("latest", None), ("", None),
     ("git+https://github.com/a/b.git", None), ("github:a/b", None), ("file:../x", None),
     ("npm:other@1.2.3", None), ("workspace:*", None)],
)
def test_clean_npm_version(spec, expected):
    assert clean_npm_version(spec) == expected


def test_parse_package_json(sample_repo):
    text = (sample_repo / "package.json").read_text()
    deps = parse_package_json(text, "package.json")
    assert [(d.name, d.version, d.line) for d in deps] == [("express", "4.16.0", 5), ("lodash", "4.17.15", 6), ("mocha", "5.2.0", 9)]
    assert deps[1].text == '"lodash": "^4.17.15"'


def test_parse_package_json_malformed():
    assert parse_package_json("{not json", "package.json") == []
    assert parse_package_json("[]", "package.json") == []
    assert parse_package_json('{"dependencies": {"a": 1, "b": "^1.0.0"}}', "p.json")[0].name == "b"


def test_parse_package_lock_v3_and_v1():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "root", "version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/a/node_modules/lodash": {"version": "3.0.0"},
        "node_modules/linked": {"link": True, "version": "9.9.9"},
    }})
    got = sorted((d.name, d.version) for d in parse_package_lock(v3, "package-lock.json"))
    assert got == [("lodash", "3.0.0"), ("lodash", "4.17.15")]

    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "express": {"version": "4.16.0", "dependencies": {"qs": {"version": "6.5.1"}}},
        "lodash": {"version": "4.17.15"},
    }})
    got = sorted((d.name, d.version) for d in parse_package_lock(v1, "package-lock.json"))
    assert got == [("express", "4.16.0"), ("lodash", "4.17.15"), ("qs", "6.5.1")]
    assert parse_package_lock("nope", "x") == []


def test_collect_prefers_lockfile_and_walks_subdirs(tmp_path):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "package.json").write_text('{"dependencies": {"lodash": "^4.0.0"}}')
    (tmp_path / "web" / "package-lock.json").write_text('{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}')
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "package.json").write_text('{"dependencies": {"express": "4.16.0"}}')
    (tmp_path / "requirements-dev.txt").write_text("pytest==7.0.0\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package.json").write_text('{"dependencies": {"ignored": "1.0.0"}}')
    deps, manifests = collect_dependencies(tmp_path, Settings())
    assert sorted(manifests) == ["api/package.json", "requirements-dev.txt", "web/package-lock.json"]
    assert sorted((d.name, d.version) for d in deps) == [("express", "4.16.0"), ("lodash", "4.17.15"), ("pytest", "7.0.0")]


# ------------------------------------------------------------------ OSV client / analyzer (mocked HTTP)
def make_client(osv_vuln, calls=None):
    vulns = {"GHSA-p6mc-m468-83gw": osv_vuln("osv_ghsa_lodash.json"),
             "PYSEC-2021-142": osv_vuln("osv_pysec_pyyaml.json")}
    affected = {("npm", "lodash", "4.17.15"): ["GHSA-p6mc-m468-83gw"],
                ("PyPI", "pyyaml", "5.3"): ["PYSEC-2021-142", "../../evil"]}  # second id must be rejected

    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, str(request.url)))
        if request.method == "POST":
            body = json.loads(request.content)
            results = []
            for q in body["queries"]:
                key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
                results.append({"vulns": [{"id": i} for i in affected.get(key, [])]})
            return httpx.Response(200, json={"results": results})
        vid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=vulns[vid]) if vid in vulns else httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def ctx_for(root, **kw):
    return AnalysisContext(root=root, languages=detect_languages(root), settings=Settings(**kw))


def test_osv_client_batch_and_id_validation(osv_vuln):
    client = OSVClient(Settings(), make_client(osv_vuln))
    from app.analyzers.dependency_scan import Dependency
    deps = [Dependency("npm", "lodash", "4.17.15", "p.json"), Dependency("PyPI", "pyyaml", "5.3", "r.txt"),
            Dependency("npm", "clean", "1.0.0", "p.json")]
    assert client.query_batch(deps) == [["GHSA-p6mc-m468-83gw"], ["PYSEC-2021-142"], []]  # '../../evil' dropped
    assert client.get_vuln("../../etc/passwd") is None
    assert client.get_vuln("DOES-NOT-EXIST") is None


def test_dependency_analyzer_end_to_end(sample_repo, osv_vuln):
    calls = []
    out = DependencyAnalyzer(make_client(osv_vuln, calls)).analyze(ctx_for(sample_repo))
    by_rule = {f.rule_id: f for f in out.findings}
    assert set(by_rule) == {"GHSA-p6mc-m468-83gw", "PYSEC-2021-142"}

    lodash = by_rule["GHSA-p6mc-m468-83gw"]
    assert (lodash.file, lodash.line, lodash.severity) == ("package.json", 6, Severity.HIGH)
    pyyaml = by_rule["PYSEC-2021-142"]
    assert (pyyaml.file, pyyaml.line, pyyaml.severity) == ("requirements.txt", 2, Severity.CRITICAL)
    assert "Checked" in out.message
    # one batch POST + one GET per unique valid advisory id, nothing else
    assert sum(m == "POST" for m, _ in calls) == 1
    assert sorted(u.rsplit("/", 1)[-1] for m, u in calls if m == "GET") == ["GHSA-p6mc-m468-83gw", "PYSEC-2021-142"]


def test_dependency_analyzer_only_sends_names_and_versions(sample_repo, osv_vuln):
    seen = []

    def handler(request):
        if request.method == "POST":
            seen.append(request.content.decode())
        return httpx.Response(200, json={"results": [{} for _ in json.loads(request.content)["queries"]]})

    DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(handler))).analyze(ctx_for(sample_repo))
    payload = json.loads(seen[0])
    for q in payload["queries"]:
        assert set(q) == {"package", "version"} and set(q["package"]) == {"name", "ecosystem"}


def test_dependency_analyzer_skips_and_errors(tmp_path):
    with pytest.raises(AnalyzerSkipped):
        DependencyAnalyzer().analyze(ctx_for(tmp_path))
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n")
    with pytest.raises(AnalyzerSkipped):
        DependencyAnalyzer().analyze(ctx_for(tmp_path, osv_enabled=False))

    def boom(request):
        return httpx.Response(500)
    with pytest.raises(AnalyzerError, match="OSV API request failed"):
        DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(boom))).analyze(ctx_for(tmp_path))

    def bad_shape(request):
        return httpx.Response(200, json={"results": []})
    with pytest.raises(AnalyzerError, match="unexpected response"):
        DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(bad_shape))).analyze(ctx_for(tmp_path))


def test_missing_vuln_details_still_reported(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n")

    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]}]})
        return httpx.Response(503)

    out = DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(handler))).analyze(ctx_for(tmp_path))
    assert len(out.findings) == 1 and "details unavailable" in out.findings[0].title
    assert out.findings[0].severity is Severity.MEDIUM


def test_manifest_without_pins(tmp_path):
    (tmp_path / "requirements.txt").write_text("numpy>=1.0\n")
    out = DependencyAnalyzer().analyze(ctx_for(tmp_path))
    assert out.findings == [] and "No pinned" in out.message


# ------------------------------------------------------------------ dev / range flags
from app.analyzers.dependency_scan import is_dev_requirements_file, is_exact_npm_spec, merge_aliases  # noqa: E402


@pytest.mark.parametrize("name,dev", [
    ("requirements.txt", False), ("requirements-prod.txt", False), ("requirements-base.txt", False),
    ("requirements-dev.txt", True), ("dev-requirements.txt", True), ("requirements_test.txt", True),
    ("requirements-docs.txt", True), ("requirements-ci.txt", True), ("requirements.lint.txt", True),
    ("requirements-device.txt", False),            # 'dev' must be a whole token, not a substring
])
def test_dev_requirements_file_names(name, dev):
    assert is_dev_requirements_file(name) is dev


@pytest.mark.parametrize("spec,exact", [("4.16.0", True), ("=4.16.0", True), ("v1.2.3", True), ("1.2.3-beta.1", True),
                                        ("^4.16.0", False), ("~1.2.3", False), (">=1.0.0", False), ("1.x", False)])
def test_exact_npm_spec(spec, exact):
    assert is_exact_npm_spec(spec) is exact


def test_requirements_dev_flag_and_tags():
    deps = parse_requirements("pytest==7.0.0\n", "requirements-dev.txt", dev=True)
    assert deps[0].dev and deps[0].tags == ["dev-dependency"]
    assert parse_requirements("flask==1.0\n", "requirements.txt")[0].tags == []


def test_package_json_flags_dev_and_range(sample_repo):
    deps = {d.name: d for d in parse_package_json((sample_repo / "package.json").read_text(), "package.json")}
    assert deps["express"].tags == []                                   # exact pin, runtime
    assert deps["lodash"].tags == ["unpinned-range"]                    # ^4.17.15
    assert deps["mocha"].tags == ["dev-dependency", "unpinned-range"]   # devDependency with ~5.2.0


def test_lockfile_dev_flags():
    v3 = json.dumps({"packages": {
        "": {"dependencies": {"lodash": "^4"}, "devDependencies": {"jest": "^29"}},
        "node_modules/jest": {"version": "29.0.0", "dev": True},
        "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/a/node_modules/shared": {"version": "1.0.0", "dev": True},
        "node_modules/b/node_modules/shared": {"version": "1.0.0"},       # same package also used in production
    }})
    got = {(d.name, d.version): d for d in parse_package_lock(v3, "package-lock.json")}
    assert got[("jest", "29.0.0")].tags == ["dev-dependency"]
    assert got[("lodash", "4.17.15")].tags == []
    assert got[("shared", "1.0.0")].dev is False                         # dev only if EVERY use is dev
    v1 = json.dumps({"dependencies": {"mocha": {"version": "5.2.0", "dev": True, "dependencies": {"debug": {"version": "3.1.0", "dev": True}}}}})
    assert all(d.dev for d in parse_package_lock(v1, "package-lock.json"))
    assert all(d.exact for d in parse_package_lock(v1, "package-lock.json"))   # lockfile versions are exact


def test_dependency_findings_carry_tags(sample_repo, osv_vuln):
    out = DependencyAnalyzer(make_client(osv_vuln)).analyze(ctx_for(sample_repo))
    by_rule = {f.rule_id: f for f in out.findings}
    assert by_rule["GHSA-p6mc-m468-83gw"].tags == ["unpinned-range"]     # lodash ^4.17.15, no lockfile
    assert by_rule["PYSEC-2021-142"].tags == []                           # pinned in requirements.txt


# ------------------------------------------------------------------ advisory alias merging
def test_merge_aliases_collapses_same_issue_across_databases(osv_vuln):
    ghsa = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2020-1111"], "summary": "S",
            "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]}}
    pysec = {"id": "PYSEC-2020-1", "aliases": ["CVE-2020-1111", "GHSA-aaaa-bbbb-cccc"],
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
             "affected": [{"package": {"name": "x", "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "2.0"}]}]}]}
    other = {"id": "GHSA-zzzz-yyyy-xxxx", "aliases": [], "summary": "unrelated"}
    merged = merge_aliases([pysec, other, ghsa])
    assert [m["id"] for m in merged] == ["GHSA-aaaa-bbbb-cccc", "GHSA-zzzz-yyyy-xxxx"]   # one per distinct issue
    m = merged[0]
    assert m["aliases"] == ["CVE-2020-1111", "PYSEC-2020-1"]                              # every other id kept
    assert m["database_specific"]["severity"] == "HIGH" and m["database_specific"]["cwe_ids"] == ["CWE-79"]
    assert m["affected"] and m["severity"]                                                  # gaps filled from the PYSEC record


def test_merge_aliases_links_through_shared_alias_and_missing_details():
    a = {"id": "GHSA-1111-1111-1111", "aliases": ["CVE-9"]}
    b = {"id": "PYSEC-9", "aliases": ["CVE-9"]}                     # linked only via the shared CVE
    c = {"id": "OSV-STUB", "summary": "Known vulnerability (details unavailable)"}   # no aliases: stays separate
    merged = merge_aliases([c, b, a])
    assert [m["id"] for m in merged] == ["GHSA-1111-1111-1111", "OSV-STUB"]
    assert merge_aliases([]) == []
    assert [m["id"] for m in merge_aliases([c])] == ["OSV-STUB"]


def test_analyzer_reports_one_finding_for_aliased_advisories(tmp_path, osv_vuln):
    (tmp_path / "package-lock.json").write_text('{"packages": {"node_modules/lodash": {"version": "4.17.15"}}}')
    ghsa = osv_vuln("osv_ghsa_lodash.json")
    dup = {"id": "PYSEC-2020-999", "aliases": ["CVE-2020-8203", "GHSA-p6mc-m468-83gw"], "summary": "dup of the GHSA"}
    records = {ghsa["id"]: ghsa, dup["id"]: dup}

    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"results": [{"vulns": [{"id": i} for i in records]}]})
        return httpx.Response(200, json=records[request.url.path.rsplit("/", 1)[-1]])

    out = DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(handler))).analyze(ctx_for(tmp_path))
    assert [f.rule_id for f in out.findings] == ["GHSA-p6mc-m468-83gw"]      # GHSA preferred, duplicate merged away
    assert "PYSEC-2020-999" in out.findings[0].description
    assert "1 duplicate advisory (aliases) merged" in out.message


def test_withdrawn_advisories_are_ignored(tmp_path, osv_vuln):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3\nflask==0.12.2\n")
    live = osv_vuln("osv_pysec_pyyaml.json")
    retracted = {"id": "GHSA-dead-dead-dead", "summary": "mistake", "withdrawn": "2023-05-01T00:00:00Z"}

    def handler(request):
        if request.method == "POST":
            qs = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": live["id"]}]} if q["package"]["name"] == "pyyaml" else {"vulns": [{"id": retracted["id"]}]}
                for q in qs]})
        vid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=live if vid == live["id"] else retracted)

    out = DependencyAnalyzer(httpx.Client(transport=httpx.MockTransport(handler))).analyze(ctx_for(tmp_path))
    assert [f.rule_id for f in out.findings] == ["PYSEC-2021-142"]
    assert "1 withdrawn advisory ignored" in out.message


# ------------------------------------------------------------------ direct vs transitive
def lock_v3(root, packages):
    return json.dumps({"lockfileVersion": 3, "packages": {"": root, **packages}})


def test_lockfile_v3_direct_vs_transitive_with_via_chain():
    text = lock_v3({"dependencies": {"express": "^4"}, "devDependencies": {"mocha": "^5"}}, {
        "node_modules/express": {"version": "4.16.0", "dependencies": {"body-parser": "1"}},
        "node_modules/body-parser": {"version": "1.18.0", "dependencies": {"qs": "6"}},
        "node_modules/qs": {"version": "6.5.1"},
        "node_modules/mocha": {"version": "5.2.0", "dev": True, "dependencies": {"debug": "3"}},
        "node_modules/debug": {"version": "3.1.0", "dev": True},
    })
    got = {d.name: d for d in parse_package_lock(text, "package-lock.json")}
    assert got["express"].direct and got["express"].via == () and got["express"].tags == []
    assert not got["qs"].direct and got["qs"].via == ("express", "body-parser", "qs")
    assert got["qs"].tags == ["transitive-dependency"]
    assert got["mocha"].tags == ["dev-dependency"]
    assert got["debug"].via == ("mocha", "debug") and got["debug"].tags == ["dev-dependency", "transitive-dependency"]


def test_nested_copy_of_a_direct_dependency_is_transitive():
    text = lock_v3({"dependencies": {"lodash": "^4"}}, {
        "node_modules/lodash": {"version": "4.17.21"},
        "node_modules/old-lib": {"version": "1.0.0", "dependencies": {"lodash": "^3"}},
        "node_modules/old-lib/node_modules/lodash": {"version": "3.10.1"},
    })
    got = {(d.name, d.version): d for d in parse_package_lock(text, "package-lock.json")}
    assert got[("lodash", "4.17.21")].direct
    nested = got[("lodash", "3.10.1")]
    assert not nested.direct and nested.tags == ["transitive-dependency"]


def test_same_version_used_directly_and_transitively_counts_as_direct():
    text = lock_v3({"dependencies": {"a": "1", "shared": "1"}}, {
        "node_modules/a": {"version": "1.0.0", "dependencies": {"shared": "1"}},
        "node_modules/shared": {"version": "1.0.0"},
    })
    assert {d.name: d.direct for d in parse_package_lock(text, "package-lock.json")}["shared"] is True


def test_via_chain_handles_cycles_depth_and_orphans():
    cyc = lock_v3({"dependencies": {"root-dep": "1"}}, {
        "node_modules/root-dep": {"version": "1.0.0", "dependencies": {"a": "1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "1"}},      # a <-> b cycle
        "node_modules/orphan": {"version": "1.0.0"},                                # required by nobody
    })
    got = {d.name: d for d in parse_package_lock(cyc, "package-lock.json")}
    assert got["b"].via == ("root-dep", "a", "b")
    assert not got["orphan"].direct and got["orphan"].via == ()                     # still tagged, no chain
    deep = lock_v3({"dependencies": {"p0": "1"}}, {f"node_modules/p{i}": {"version": "1.0.0", "dependencies": {f"p{i + 1}": "1"}} for i in range(15)})
    assert next(d for d in parse_package_lock(deep, "l") if d.name == "p14").via == ()   # deeper than the search limit


def test_lockfile_v1_uses_sibling_package_json_for_direct_names():
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "express": {"version": "4.16.0", "requires": {"qs": "6"}},
        "qs": {"version": "6.5.1"},                                  # hoisted to top level but NOT direct
        "ms": {"version": "2.0.0", "dependencies": {"inner": {"version": "1.0.0"}}},
    }})
    got = {d.name: d for d in parse_package_lock(v1, "package-lock.json", direct_names={"express", "ms"})}
    assert got["express"].direct and got["ms"].direct
    assert not got["qs"].direct and got["qs"].via == ("express", "qs")
    assert not got["inner"].direct                                    # nested entries are never direct
    unknown = {d.name: d for d in parse_package_lock(v1, "package-lock.json")}   # no package.json: top level = direct
    assert unknown["qs"].direct and not unknown["inner"].direct and unknown["inner"].via == ()


def test_collect_reads_sibling_package_json_for_v1(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4.16.0"}}')
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "express": {"version": "4.16.0", "requires": {"qs": "6"}}, "qs": {"version": "6.5.1"}}}))
    deps, _ = collect_dependencies(tmp_path, Settings())
    by = {d.name: d for d in deps}
    assert by["express"].direct and not by["qs"].direct and by["qs"].via == ("express", "qs")


def test_requirements_and_package_json_entries_are_direct():
    assert parse_requirements("flask==1.0\n", "requirements.txt")[0].direct
    assert all(d.direct for d in parse_package_json('{"dependencies": {"a": "1.0.0"}}', "package.json"))


def test_transitive_finding_explains_how_to_fix(tmp_path, osv_vuln):
    (tmp_path / "package-lock.json").write_text(lock_v3({"dependencies": {"express": "^4"}}, {
        "node_modules/express": {"version": "4.16.0", "dependencies": {"lodash": "4"}},
        "node_modules/lodash": {"version": "4.17.15"},
    }))
    out = DependencyAnalyzer(make_client(osv_vuln)).analyze(ctx_for(tmp_path))
    (f,) = out.findings
    assert f.tags == ["transitive-dependency"]
    assert "Introduced through: express > lodash" in f.remediation
    assert "Upgrade `express`" in f.remediation and "overrides" in f.remediation
    assert "Upgrade `lodash` from 4.17.15 to 4.17.19" in f.remediation    # the original advice is kept

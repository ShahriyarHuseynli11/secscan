"""Dependency vulnerability scan for ``requirements*.txt``, ``package.json`` and
``package-lock.json`` using the OSV.dev API (https://osv.dev).

Manifests are only *parsed as text/JSON* - nothing is installed or executed. Only package
names and versions are sent to OSV; no source code leaves the server.

Version resolution
* requirements.txt : only exact pins (``pkg==1.2.3``) can be checked.
* package-lock.json: exact installed versions (preferred when present next to package.json).
* package.json     : the declared minimum version of the range (``^4.17.1`` -> ``4.17.1``).
"""
from __future__ import annotations

import json
import re
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import httpx

from app.analyzers.base import AnalysisContext, Analyzer, AnalyzerError, AnalyzerOutput, AnalyzerSkipped
from app.config import Settings
from app.core.language_detect import iter_repo_files
from app.normalizer.parsers import parse_osv_vuln
from app.normalizer.schema import NormalizedFinding

MAX_MANIFEST_BYTES = 5_000_000
MAX_DEPENDENCIES = 3000
MAX_VULN_DETAILS = 300
BATCH_SIZE = 500
_VULN_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,80}$")

PYPI, NPM = "PyPI", "npm"


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    manifest: str          # repo-relative path
    line: int | None = None
    text: str = ""         # the manifest line, for display
    dev: bool = False      # only needed for development / builds
    exact: bool = True     # False when the version was inferred from a range
    direct: bool = True    # False when another package pulled it in (transitive)
    via: tuple[str, ...] = ()  # chain "direct-dep > ... > this package" (name-level, approximate)

    @property
    def tags(self) -> list[str]:
        return (
            (["dev-dependency"] if self.dev else [])
            + ([] if self.exact else ["unpinned-range"])
            + ([] if self.direct else ["transitive-dependency"])
        )

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)


# ----------------------------------------------------------------------------- parsers

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!\-]*)(?=\s|;|$)"
)


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_DEV_REQUIREMENTS = re.compile(r"(^|[-_.])(dev|test|tests|testing|lint|ci|docs?)([-_.]|$)")


def is_dev_requirements_file(filename: str) -> bool:
    """requirements-dev.txt, dev-requirements.txt, requirements_test.txt ... (not requirements.txt)."""
    return bool(_DEV_REQUIREMENTS.search(filename.lower().removesuffix(".txt")))


def parse_requirements(text: str, manifest: str, dev: bool = False) -> list[Dependency]:
    deps: list[Dependency] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-")) or "://" in line:
            continue
        m = _REQ_RE.match(line)
        if m:
            deps.append(Dependency(PYPI, _pep503(m.group(1)), m.group(2), manifest, lineno, raw.strip(), dev=dev))
    return deps


_SEMVER_RE = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?")
_SKIP_SPEC_PREFIXES = ("git", "http", "file:", "link:", "workspace:", "npm:", "github:", "./", "../", "/")


def clean_npm_version(spec: str) -> str | None:
    """'^4.17.1' -> '4.17.1'; '4.x', '*', 'latest', '<2.0.0', URLs -> None."""
    spec = spec.strip()
    if not spec or spec.startswith(_SKIP_SPEC_PREFIXES) or spec in {"*", "latest", "next"}:
        return None
    branch = re.split(r"\|\||\s-\s", spec)[0].strip()
    if not branch:
        return None
    # Split comparators (e.g. '>=1.2.3 <2.0.0') and ignore upper-bound-only comparators ('<2.0.0', '<=2.0.0').
    for token in branch.split():
        if token.startswith("<"):
            continue
        m = _SEMVER_RE.search(token)
        if m:
            return m.group(0)
    return None


_EXACT_NPM = re.compile(r"^=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?$")


def is_exact_npm_spec(spec: str) -> bool:
    """'4.16.0' / '=4.16.0' / 'v4.16.0' are exact; '^4.16.0', '~4.16', '>=4' are ranges."""
    return bool(_EXACT_NPM.match(spec.strip()))


def _index_package_json_lines(text: str) -> tuple[dict[str, int], dict[str, list[tuple[int, str]]]]:
    """Single-pass index of section start lines and quoted-key lines."""
    sections: dict[str, int] = {}
    key_lines: dict[str, list[tuple[int, str]]] = {}
    key_re = re.compile(r'^\s*"([^"]+)"\s*:')
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = key_re.match(line)
        if not m:
            continue
        key = m.group(1)
        if key in ("dependencies", "devDependencies", "optionalDependencies") and key not in sections:
            sections[key] = lineno
        key_lines.setdefault(key, []).append((lineno, line.strip()))
    return sections, key_lines


def _find_dep_line(
    name: str, section: str, sections: dict[str, int], key_lines: dict[str, list[tuple[int, str]]]
) -> tuple[int | None, str]:
    hits = key_lines.get(name)
    if not hits:
        return None, ""
    sec_start = sections.get(section, 0)
    for lineno, line in hits:
        if lineno > sec_start:
            return lineno, line
    return hits[0]


def parse_package_json(text: str, manifest: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    sections, key_lines = _index_package_json_lines(text)
    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            version = clean_npm_version(spec)
            if not version:
                continue
            lineno, line = _find_dep_line(name, section, sections, key_lines)
            deps.append(Dependency(NPM, name, version, manifest, lineno, line,
                                   dev=section == "devDependencies", exact=is_exact_npm_spec(spec)))
    return deps


def _names(table: object) -> set[str]:
    return {n for n in table if isinstance(n, str)} if isinstance(table, dict) else set()


def _chain_to_direct(name: str, parents: dict[str, set[str]], direct: set[str], max_depth: int = 8) -> tuple[str, ...]:
    """Shortest path from a direct dependency down to ``name`` (name-level, so approximate)."""
    queue: deque[tuple[str, ...]] = deque([(name,)])  # paths run from the package upward
    seen = {name}
    while queue:
        path = queue.popleft()
        if len(path) > max_depth:
            continue
        for parent in sorted(parents.get(path[-1], ())):
            if parent in seen:
                continue
            if parent in direct:
                return tuple(reversed((*path, parent)))
            seen.add(parent)
            queue.append((*path, parent))
    return ()


def parse_package_lock(text: str, manifest: str, direct_names: set[str] | None = None) -> list[Dependency]:
    """Parse lockfile v1/v2/v3 into exact-version dependencies.

    ``direct_names`` (from the sibling package.json) is only needed for v1 lockfiles, which carry no
    root entry. A package is *dev* only if every use is dev, and *direct* if any use is a direct one.
    """
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []

    entries: list[tuple[object, object, bool, bool]] = []  # name, version, dev, top-level?
    parents: dict[str, set[str]] = {}
    root_direct: set[str] | None = None

    def note_requires(parent: str, table: object) -> None:
        for child in _names(table):
            parents.setdefault(child, set()).add(parent)

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfile v2 / v3
        root = packages.get("")
        if isinstance(root, dict):
            root_direct = set()
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                root_direct |= _names(root.get(section))
        for path, info in packages.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            if "node_modules/" not in path:
                continue  # workspace package entry, not an installed third-party dependency
            alias_name = path.rsplit("node_modules/", 1)[-1]
            real_name = info.get("name") if isinstance(info.get("name"), str) and info.get("name") else alias_name
            is_dev = info.get("dev") is True or info.get("devOptional") is True
            entries.append((real_name, info.get("version"), is_dev, path.count("node_modules/") == 1))
            note_requires(real_name, info.get("dependencies"))
            note_requires(real_name, info.get("optionalDependencies"))
    else:  # lockfile v1: nested "dependencies"
        stack: list[tuple[object, bool]] = [(data.get("dependencies"), True)]
        while stack:
            table, top = stack.pop()
            if not isinstance(table, dict):
                continue
            for name, info in table.items():
                if isinstance(info, dict):
                    entries.append((name, info.get("version"), info.get("dev") is True, top))
                    note_requires(str(name), info.get("requires"))
                    stack.append((info.get("dependencies"), False))

    direct = root_direct if root_direct is not None else direct_names   # None = unknown
    merged: dict[tuple[str, str], dict] = {}
    for name, version, dev, top in entries:
        if not (isinstance(name, str) and isinstance(version, str) and _SEMVER_RE.fullmatch(version)):
            continue
        is_direct = top and (direct is None or name in direct)
        cur = merged.setdefault((name, version), {"dev": True, "direct": False})
        cur["dev"] = cur["dev"] and dev
        cur["direct"] = cur["direct"] or is_direct

    out = []
    for (name, version), flags in merged.items():
        via = () if flags["direct"] or direct is None else _chain_to_direct(name, parents, direct)
        out.append(Dependency(NPM, name, version, manifest, None, f"{name}@{version}", dev=flags["dev"],
                              direct=flags["direct"], via=via))
    return out


def _sibling_direct_names(package_json: Path | None) -> set[str] | None:
    if package_json is None:
        return None
    try:
        if package_json.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        data = json.loads(package_json.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    names: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        names |= _names(data.get(section))
    return names


def _is_requirements_manifest(rel: str, name: str) -> bool:
    if re.fullmatch(r"[\w.\-]*requirements[\w.\-]*\.txt", name):
        return True
    parts = rel.lower().split("/")
    return len(parts) >= 2 and parts[-2] == "requirements" and name.endswith(".txt")


def collect_dependencies(root: Path, settings: Settings) -> tuple[list[Dependency], list[str]]:
    """Find manifests under ``root`` and return (dependencies, manifest paths)."""
    files = {p.relative_to(root).as_posix(): p for p in iter_repo_files(root, settings.max_files)}
    deps: list[Dependency] = []
    manifests: list[str] = []
    parsed_lock_dirs: set[str] = set()

    def read(path: Path) -> str | None:
        try:
            if path.stat().st_size > MAX_MANIFEST_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    # Parse lockfiles first so package.json only defers to a readable, valid lockfile.
    for rel, path in sorted(files.items()):
        if path.name.lower() != "package-lock.json":
            continue
        directory = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        text = read(path)
        if text is None:
            continue
        lock_deps = parse_package_lock(text, rel, _sibling_direct_names(files.get(f"{directory}package.json")))
        if lock_deps or _looks_like_valid_json_dict(text):
            manifests.append(rel)
            deps.extend(lock_deps)
            parsed_lock_dirs.add(directory)

    for rel, path in sorted(files.items()):
        name = path.name.lower()
        directory = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
        if _is_requirements_manifest(rel, name):
            text = read(path)
            if text is not None:
                manifests.append(rel)
                deps.extend(parse_requirements(text, rel, dev=is_dev_requirements_file(name)))
        elif name == "package.json":
            if directory in parsed_lock_dirs:
                continue  # sibling lockfile parsed cleanly with exact versions
            text = read(path)
            if text is not None:
                manifests.append(rel)
                deps.extend(parse_package_json(text, rel))
    return deps[:MAX_DEPENDENCIES], manifests


def _looks_like_valid_json_dict(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict)
    except (json.JSONDecodeError, RecursionError):
        return False


# ----------------------------------------------------------------------------- OSV client

class OSVClient:
    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        self.settings = settings
        self._owns_client = client is None
        self.client = client or httpx.Client(
            timeout=settings.osv_timeout_seconds, follow_redirects=False,
            headers={"User-Agent": "secscan/1.0"},
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> "OSVClient":
        return self

    def __exit__(self, *exc) -> None:  # noqa: ANN002
        self.close()

    def query_batch(self, deps: list[Dependency]) -> list[list[str]]:
        """Return, for each dependency, the list of OSV vulnerability ids affecting it."""
        results: list[list[str]] = []
        for i in range(0, len(deps), BATCH_SIZE):
            chunk = deps[i:i + BATCH_SIZE]
            payload = {"queries": [
                {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in chunk
            ]}
            try:
                resp = self.client.post(self.settings.osv_batch_url, json=payload)
                resp.raise_for_status()
                data = resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise AnalyzerError(f"OSV API request failed: {type(exc).__name__}") from None
            items = data.get("results", [])
            if len(items) != len(chunk):
                raise AnalyzerError("OSV API returned an unexpected response.")
            for item in items:
                ids = [v.get("id") for v in (item or {}).get("vulns", []) or []]
                results.append([v for v in ids if isinstance(v, str) and _VULN_ID_RE.match(v)])
        return results

    def get_vuln(self, vuln_id: str) -> dict | None:
        if not _VULN_ID_RE.match(vuln_id):
            return None
        url = self.settings.osv_vuln_url.format(id=quote(vuln_id, safe=""))
        try:
            resp = self.client.get(url)
            resp.raise_for_status()
            data = resp.json()
            return data if isinstance(data, dict) else None
        except (httpx.HTTPError, ValueError):
            return None


# ----------------------------------------------------------------------------- advisory de-duplication

def _rep_rank(vuln: dict) -> tuple:
    """Prefer GitHub advisories (they carry severity + CWE), then any record with a severity."""
    has_sev = bool(vuln.get("severity") or (vuln.get("database_specific") or {}).get("severity"))
    return (0 if str(vuln.get("id", "")).startswith("GHSA-") else 1, 0 if has_sev else 1, str(vuln.get("id", "")))


def _merge_group(group: list[dict]) -> dict:
    rep = min(group, key=_rep_rank)
    merged = dict(rep)
    all_ids = {str(v.get("id")) for v in group} | {a for v in group for a in v.get("aliases", []) or []}
    merged["aliases"] = sorted(all_ids - {str(rep.get("id"))})
    spec = dict(rep.get("database_specific") or {})
    for other in group:  # fill gaps in the representative from the other records
        if not merged.get("severity") and other.get("severity"):
            merged["severity"] = other["severity"]
        if not merged.get("affected") and other.get("affected"):
            merged["affected"] = other["affected"]
        for key in ("summary", "details"):
            if not merged.get(key) and other.get(key):
                merged[key] = other[key]
        for key in ("severity", "cwe_ids"):
            if not spec.get(key) and (other.get("database_specific") or {}).get(key):
                spec[key] = other["database_specific"][key]
    if spec:
        merged["database_specific"] = spec
    return merged


def merge_aliases(vulns: list[dict]) -> list[dict]:
    """Collapse records describing the same issue (GHSA-.. = CVE-.. = PYSEC-..) into one.

    Records are linked when one's id appears in another's ``aliases`` (or they share an alias).
    """
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for v in vulns:
        first = str(v.get("id"))
        for name in {first, *(v.get("aliases", []) or [])}:
            parent[find(str(name))] = find(first)

    groups: dict[str, list[dict]] = {}
    for v in vulns:
        groups.setdefault(find(str(v.get("id"))), []).append(v)
    return sorted((_merge_group(g) for g in groups.values()), key=lambda v: str(v.get("id")))


# ----------------------------------------------------------------------------- analyzer

class DependencyAnalyzer(Analyzer):
    name = "osv"

    def __init__(self, client: httpx.Client | None = None):
        self._client = client  # injectable for tests

    def analyze(self, ctx: AnalysisContext) -> AnalyzerOutput:
        if not ctx.settings.osv_enabled:
            raise AnalyzerSkipped("Dependency scanning is disabled.")

        deps, manifests = collect_dependencies(ctx.root, ctx.settings)
        if not manifests:
            raise AnalyzerSkipped("No requirements.txt / package.json found.")
        if not deps:
            return AnalyzerOutput([], f"No pinned dependencies to check in {len(manifests)} manifest(s).")

        deadline = time.monotonic() + ctx.settings.analyzer_timeout_seconds
        with OSVClient(ctx.settings, self._client) as osv:
            unique: dict[tuple[str, str, str], Dependency] = {d.key: d for d in deps}
            unique_list = list(unique.values())
            ids_per_dep = osv.query_batch(unique_list)
            vuln_ids = {key: ids for key, ids in zip(unique.keys(), ids_per_dep) if ids}

            all_ids = sorted({vid for ids in vuln_ids.values() for vid in ids})
            capped = len(all_ids) > MAX_VULN_DETAILS
            details: dict[str, dict | None] = {}
            target_ids = all_ids[:MAX_VULN_DETAILS]
            if target_ids:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    futures = {pool.submit(osv.get_vuln, vid): vid for vid in target_ids}
                    for fut, vid in futures.items():
                        remaining = max(0.0, deadline - time.monotonic())
                        if remaining == 0.0:
                            fut.cancel()
                            details[vid] = None
                            continue
                        try:
                            details[vid] = fut.result(timeout=remaining)
                        except FutureTimeoutError:
                            fut.cancel()
                            details[vid] = None

        withdrawn = merged_away = 0
        merged_per_key: dict[tuple[str, str, str], list[dict]] = {}
        for key, ids in vuln_ids.items():
            records = []
            for vid in ids:
                vuln = details.get(vid) or {"id": vid, "summary": "Known vulnerability (details unavailable)"}
                if vuln.get("withdrawn"):  # retracted advisory: never report it
                    withdrawn += 1
                    continue
                records.append(vuln)
            merged = merge_aliases(records)
            merged_away += len(records) - len(merged)
            merged_per_key[key] = merged

        findings: list[NormalizedFinding] = []
        for dep in deps:
            for vuln in merged_per_key.get(dep.key, []):
                findings.append(parse_osv_vuln(
                    vuln, package=dep.name, ecosystem=dep.ecosystem, version=dep.version,
                    manifest_file=dep.manifest, manifest_line=dep.line, manifest_text=dep.text,
                    tags=dep.tags, via=dep.via,
                ))
        note = f"Checked {len(unique)} package version(s) in {len(manifests)} manifest(s)."
        if merged_away:
            note += f" {merged_away} duplicate advisor{'y' if merged_away == 1 else 'ies'} (aliases) merged."
        if withdrawn:
            note += f" {withdrawn} withdrawn advisor{'y' if withdrawn == 1 else 'ies'} ignored."
        if capped:
            note += f" Details limited to the first {MAX_VULN_DETAILS} advisories."
        return AnalyzerOutput(findings, note)

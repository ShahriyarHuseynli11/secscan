# SecScan: static security analysis for public GitHub repositories

Paste a public GitHub URL. SecScan shallow-clones it into a temporary directory, runs **Bandit**,
**Semgrep** (`p/security-audit` + `p/owasp-top-ten`), a custom **secrets detector** (regex + entropy)
and an **OSV dependency check**, normalises every result into one schema, stores it in SQLite and
shows it on a dashboard with a 0-100 security score, filters, charts, scan comparison and
JSON / CSV / PDF export.

> **Static analysis only.** Code from the scanned repository is never executed, imported or built.

Beyond scanning it can **triage** (mark findings false positive / accepted risk, per repository, with a reason and an
audit trail), **correlate** results across tools, show **taint data flows**, and enforce an operator-owned **policy**,
with optional **sign-in** (roles, sessions, API tokens). See [`docs/auth-and-triage.md`](docs/auth-and-triage.md).

- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [How findings are produced](#how-findings-are-produced)
- [Security of the tool itself](#security-of-the-tool-itself)
- [Testing and the NodeGoat scan](#testing-and-the-nodegoat-scan)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)

## Screenshots

Real screenshots are **not included** in this snapshot (the project was built in a sandbox without a
browser). To add them, run the app, scan `https://github.com/OWASP/NodeGoat`, and save these views
into `docs/screenshots/` (then reference them here):

| File | View |
|---|---|
| `home.png` | Landing page with the URL form and recent scans |
| `dashboard.png` | Scan dashboard: score gauge, severity cards, three charts |
| `findings-table.png` | Filtered and sorted findings table |
| `finding-detail.png` | Finding detail: highlighted vulnerable code and fix advice |
| `compare.png` | Comparison of two scans (new / fixed / unchanged) |

<!-- ![Dashboard](docs/screenshots/dashboard.png) -->

## Architecture

```mermaid
flowchart LR
    U([Browser]) -->|REST /api| API[FastAPI<br/>validate · rate limit]
    API -->|BackgroundTasks| P[Scan pipeline]
    API <--> DB[(SQLite)]
    P --> C[Safe shallow clone<br/>120 s · 200 MB · temp dir]
    C --> A1[Bandit]
    C --> A2[Semgrep]
    C --> A3[Secrets detector]
    C --> A4[Dependency scan]
    A4 -.->|names + versions| OSV[(OSV.dev)]
    A1 & A2 & A3 & A4 --> N[Normalizer<br/>CWE · OWASP · redaction · fix advice]
    N --> S[Score 0-100]
    S --> DB
    DB --> R[JSON · CSV · PDF]
```

More diagrams (sequence, data model) and the module map: [`docs/architecture.md`](docs/architecture.md).

## Quick start

### Docker (recommended)

```bash
docker compose up --build
# create the first account (the compose file turns sign-in ON; there is no default password):
docker compose exec secscan python -m app.manage create-user --username admin --role admin
# UI + API:  http://localhost:8000     API docs: http://localhost:8000/docs
```

The compose file runs the container non-root with a read-only root filesystem, no capabilities and
resource limits; scan data lives in the `secscan-data` volume. The container needs outbound HTTPS to
`github.com`, `semgrep.dev` (rulesets) and `api.osv.dev`.

> The Dockerfile and compose file could not be built in the environment this project was written in
> (no Docker daemon). The compose YAML was validated and the application was run directly, but run
> `docker compose up --build` once and check `docker compose ps` for a healthy container.

### Local development

Requires Python 3.11+, `git`, and Node 20+ for the UI.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

# API (auto-reload) on :8000 (run from repo root so .env and ./data/secscan.db stay consistent)
uvicorn app.main:app --app-dir backend --reload --port 8000

# UI dev server on :5173 (proxies /api to :8000)
cd frontend && npm install && npm run dev
```

To serve the built UI from FastAPI instead (single process):

```bash
cd frontend && npm ci && npm run build && cd ..
SECSCAN_FRONTEND_DIST=frontend/dist uvicorn app.main:app --app-dir backend --port 8000
```

## Usage

### Web UI

1. **Home**: paste a repository URL (client-side hints, server-side validation) and press *Run scan*.
2. **Scan page**: a progress tracker (queued → cloning → analyzing), then the dashboard:
   score gauge, severity cards, severity donut, findings-per-file bars and an OWASP / CWE breakdown.
   Clicking any chart segment or card filters the findings table below it.
3. **Findings table**: filter by severity, tool, file, CWE, OWASP category or free text; sort by any
   column; paginate. Click a row for the **detail view** (highlighted vulnerable lines, explanation, fix
   advice, references, link to the exact line on GitHub).
4. **History**: every scan, filterable by repository. Tick two scans of the same repository →
   **Compare** shows score change, per-severity deltas and New / Fixed / Unchanged findings.
5. **Export & Tokens**: JSON, CSV or PDF from the scan page; manage personal API tokens on the **Tokens** page when sign-in is enabled.

A *Partial results* banner appears whenever an analyzer failed (for example Semgrep could not download
its rules), so an incomplete scan is never mistaken for a clean one.

### REST API

Interactive docs: **`/docs`** (Swagger UI) and `/redoc`.

| Method & path | Purpose |
|---|---|
| `POST /api/scans` | Start a scan `{"url": "https://github.com/owner/repo"}` → `202` |
| `GET /api/scans/{id}` | Status and metadata (poll until `completed` / `failed`) |
| `GET /api/scans?repo=owner/name` | Scan history |
| `GET /api/scans/{id}/summary` | Aggregates for the charts |
| `GET /api/scans/{id}/findings` | Filter: `severity`, `tool`, `file`, `cwe`, `owasp`, `q`, `min_confidence` (`LOW`/`MEDIUM`/`HIGH`), `tag`; `triage` (`open`/`suppressed`/`all`); sort: `sort_by`, `sort_dir`; page: `limit`, `offset` |
| `GET /api/scans/{id}/findings/{fid}` | One finding with snippet and remediation |
| `GET /api/compare?base=1&target=2` | Diff of two scans of one repository |
| `GET /api/scans/{id}/report.{json,csv,pdf}` | Download a report |
| `GET /api/repositories`, `GET /api/health` | Repository list, health check |
| `GET /api/policy` | The active server-side scan policy |
| `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` | Session cookie sign-in (send `X-Requested-With: SecScan`) |
| `GET/POST /api/auth/tokens`, `DELETE /api/auth/tokens/{id}` | API tokens for scripts: `Authorization: Bearer sst_...` |
| `POST/DELETE /api/scans/{id}/findings/{fid}/triage` | Mark a finding false positive / accepted risk, or reopen it (analyst) |
| `GET /api/triage?repo=owner/name` | Triage decisions and audit trail |

```bash
# start a scan
curl -s -X POST http://localhost:8000/api/scans \
     -H 'Content-Type: application/json' \
     -d '{"url": "https://github.com/OWASP/NodeGoat"}'

# poll, then look at the worst findings
curl -s http://localhost:8000/api/scans/1
curl -s 'http://localhost:8000/api/scans/1/findings?severity=CRITICAL,HIGH&sort_by=file&sort_dir=asc&limit=20'

# download reports
curl -OJ http://localhost:8000/api/scans/1/report.pdf
```

Invalid input never reaches the scanner: anything except `https://github.com/<owner>/<repo>` returns
`400`; exceeding the rate limit returns `429` with `Retry-After`.

### Command-line client

```bash
python scripts/scan_repo.py https://github.com/OWASP/NodeGoat --out reports/
```

A dependency-free script that starts a scan, waits, prints the score, analyzer status and top
findings, and saves the JSON / CSV / PDF reports.

## Configuration

All settings are environment variables with the `SECSCAN_` prefix (see [`.env.example`](.env.example));
list values are JSON.

| Variable | Default | Meaning |
|---|---|---|
| `SECSCAN_DATABASE_URL` | `sqlite:///./data/secscan.db` | Any SQLAlchemy URL |
| `SECSCAN_CLONE_TIMEOUT_SECONDS` | `120` | Hard clone time limit |
| `SECSCAN_CLONE_MAX_BYTES` | `209715200` | Hard repository size limit (200 MB) |
| `SECSCAN_ANALYZER_TIMEOUT_SECONDS` | `300` | Per-analyzer timeout |
| `SECSCAN_MAX_CONCURRENT_SCANS` | `2` | Simultaneous scans (others wait as *queued*) |
| `SECSCAN_MAX_QUEUED_SCANS` | `20` | Unfinished scans before new ones get `503` |
| `SECSCAN_SEMGREP_CONFIGS` | `["p/security-audit","p/owasp-top-ten"]` | Rulesets (registry names or local rule files) |
| `SECSCAN_OSV_ENABLED` | `true` | Dependency scanning |
| `SECSCAN_RATE_LIMIT_SCAN` | `5/minute` | Per-IP limit on `POST /api/scans` |
| `SECSCAN_RATE_LIMIT_EXPORT` | `30/minute` | Per-IP limit on report downloads |
| `SECSCAN_CORS_ORIGINS` | `["http://localhost:5173","http://127.0.0.1:5173"]` | Allowed browser origins |
| `SECSCAN_FRONTEND_DIST` | unset | Directory of the built React app to serve |
| `FORWARDED_ALLOW_IPS` | localhost | Proxy addresses whose `X-Forwarded-For` is trusted |
| `SECSCAN_AUTH_MODE` | `off` (Compose: `on`) | `on` requires sign-in; triage is refused when `off` |
| `SECSCAN_SESSION_HOURS` / `SECSCAN_COOKIE_SECURE` | `12` / auto | Session length; force the `Secure` cookie flag |
| `SECSCAN_LOGIN_MAX_FAILURES` / `SECSCAN_LOGIN_LOCKOUT_MINUTES` / `SECSCAN_RATE_LIMIT_LOGIN` | `5` / `5` / `10/minute` | Brute-force protection |
| `SECSCAN_TRIAGE_DEFAULT_EXPIRY_DAYS` | `90` | Accepted risks reopen after this long |
| `SECSCAN_POLICY_MIN_SEVERITY` / `_MIN_CONFIDENCE` | `LOW` / `LOW` | Drop findings below these thresholds |
| `SECSCAN_POLICY_RULE_DENY` / `_RULE_ALLOW` | `[]` / `[]` | `tool:rule_id` patterns, e.g. `["bandit:B101"]` |
| `SECSCAN_BANDIT_IGNORE_NOSEC` | `true` | `false` makes Bandit honour `# nosec` comments |

## How findings are produced

| Analyzer | Covers | Notes |
|---|---|---|
| **Bandit** | Python | Skipped if there are no `.py` files; `# nosec` is ignored (audit view); test/vendor dirs excluded |
| **Semgrep** | JavaScript/TypeScript, Java, Go, Ruby, PHP, C#, Python, Terraform, Dockerfile, … | Registry rulesets need access to `semgrep.dev` |
| **Secrets detector** | All text files | AWS, GitHub, GitLab, Slack, Google, Stripe, SendGrid and npm tokens, private keys, JWTs, DB connection strings, keyword-assigned secrets, high-entropy strings; **values are redacted** |
| **Dependency scan** | `requirements*.txt` (pinned `==`), `package-lock.json`, `package.json` | Queries OSV.dev with names and versions only. Without a lockfile the minimum version of each range is checked |

Every finding is normalised to: `id, tool, rule_id, severity, CWE, OWASP category, file, line,
code snippet, description, remediation` (plus confidence, references and a line-independent
fingerprint). Severity rules per tool and the score formula: [`docs/scoring.md`](docs/scoring.md).

### Reducing false positives

Every finding has a **severity** (impact *if real*) and a **confidence** (how likely it is real *and
relevant here*). Context lowers confidence, and the finding stays visible and counted:

| Context tag | Meaning | Confidence |
|---|---|---|
| `dev-dependency` | Only needed for development / builds | capped at LOW |
| `import-only` | Bandit flags an `import`, not a dangerous call | capped at LOW |
| `unpinned-range` | Dependency version guessed from a range (no lockfile) | one step down |
| `test-code` | Found in tests, fixtures or mocks | one step down |
| `example-code` | Found in examples, docs or `*.example` files | one step down |

In the UI, the **Trust** row on the findings table filters by minimum confidence or by tag; the same
is available as `?min_confidence=MEDIUM&tag=test-code` in the API, and tags appear in the JSON, CSV
and PDF exports. Other noise reduction: advisories that are aliases of each other (GHSA = CVE = PYSEC)
are merged into one finding, and withdrawn OSV advisories are ignored. Details and the policy:
[`docs/scoring.md`](docs/scoring.md).

**Beyond heuristics, three mechanisms use evidence or human judgement:**

- **Cross-tool correlation**: the same issue reported by different tools (same file, overlapping lines, same CWE
  family) becomes one finding, *confirmed by N tools*, with confidence raised one step.
- **Taint traces**: for Semgrep taint-mode rules the finding shows the source → … → sink data flow and is tagged
  `taint-confirmed` (confidence raised). Tested with Semgrep 1.79.
- **Dependencies**: lockfile packages are tagged *direct* / *transitive*, with the chain that pulled them in
  (`express > body-parser > qs`) and an upgrade/override hint.
- **Triage**: an analyst can mark a finding *false positive* or *accepted risk* with a reason. The decision is
  stored on the server per repository, follows the finding across all scans (it ignores line numbers), is excluded
  from the open counts and the score (the scan shows both `score` and `raw_score`), accepted risks expire, and
  everything is audited. Needs sign-in; see [`docs/auth-and-triage.md`](docs/auth-and-triage.md).
- **Policy**: the operator can set minimum severity/confidence, allow/deny rules and the `# nosec` behaviour in
  server settings only (never from the scanned repo). Anything the policy hides is reported on the scan.

## Security of the tool itself

The tool parses untrusted code, so it is defensive by design. Highlights; the full control-to-test
matrix is in [`docs/security.md`](docs/security.md):

- **URL validation** accepts only `https://github.com/<owner>/<repo>` and rebuilds the clone URL from
  the validated parts (blocks SSRF, `file://`, `ssh://`, userinfo tricks, `--upload-pack=` option injection).
- **Clone**: `git clone --depth 1 --no-tags --single-branch --no-recurse-submodules`, hooks disabled,
  HTTPS-only, symlinks neutralised, 120 s timeout + 200 MB watchdog, temp directory always deleted.
- **No `shell=True` anywhere**; analyzers run with a scrubbed environment and never inside the repo.
- **Secrets are redacted** in every stored snippet and message, whichever tool found them.
- **Rate limiting**, a global queue cap, parameterised SQL with whitelisted sorting, CSV
  formula-injection and PDF-markup protection, a strict CSP, and a non-root, read-only container.

**Sign-in is optional and off by default for local use; Docker Compose turns it on.** With `SECSCAN_AUTH_MODE=off`
anyone who can reach the API can scan and read results (triage is still refused). There is no SSO/OIDC and no
per-repository permissions. Serve it over HTTPS and keep it behind a VPN or SSO proxy for sensitive use.

## Testing and the NodeGoat scan

```bash
pip install -r requirements-dev.txt
pytest                                   # 618 tests (+1 opt-in live test), ~2.5 min, no network required
pytest -o addopts="" --cov=app --cov-report=term-missing   # 97 % line coverage
```

The suite covers the URL validator (52 hostile and valid inputs), clone limits, parsers (against
**recorded real Bandit and Semgrep output**), the normalizer, secrets detector (including a ReDoS timing
test), dependency scanning (OSV mocked), the database layer, scoring, scan comparison, all exports and
the full API including a real scan pipeline over an intentionally vulnerable sample repository
(`tests/fixtures/sample_repo`).

### Scanning an intentionally vulnerable repository: OWASP NodeGoat

```bash
make test-live            # = SECSCAN_RUN_NETWORK_TESTS=1 pytest tests/test_live_nodegoat.py -s
# or against a running server:
python scripts/scan_repo.py https://github.com/OWASP/NodeGoat
```

**What was actually observed** when this was run (a restricted sandbox that could reach GitHub but
**not** `semgrep.dev` or `api.osv.dev`), commit `c5cb68a`, ~25 s end to end:

```
NodeGoat: 77 files, 5,998 lines (JavaScript 40, HTML 24, JSON 8, YAML 4, Dockerfile 1)
score 79 (C)   1 critical, 2 high, 5 medium
  bandit   skipped   No Python files detected.
  semgrep  error     Semgrep could not download its rulesets (is semgrep.dev reachable...?)
  secrets  ok        8 findings
  osv      error     OSV API request failed: ConnectError
```

The 8 secrets findings are real: a committed **TLS private key** (`artifacts/cert/server.key`,
Critical) and hard-coded passwords in `artifacts/db-reset.js`, `test/e2e/fixtures/` and
`test/security/`. Values are redacted (`Admi********`). Four of the eight live under `test/`, so they
are tagged `test-code` and set to LOW confidence; `?min_confidence=MEDIUM` leaves four. (The score
stays 79: the private key triggers the Critical ceiling.)

With sign-in on, an analyst triaged those four `test/` findings as false positives: the open counts dropped
from 8 to 4 (`suppressed_count` 4, `total_findings` still 8), and a second scan started with an API token inherited
all four decisions automatically. (Checked live against a running server; the unit tests cover the score effect.) The two `error` rows demonstrate the *Partial results* behaviour.

**What to expect with full network access: not verified here.** From inspecting the repository:
NodeGoat contains `eval(req.body.preTax)` (and two siblings) in `app/routes/contributions.js:32-34`,
which the Semgrep rulesets are designed to flag, and a `package-lock.json` (v2) with 1,091 packages
including very old versions (e.g. `marked 0.3.5`, `express 4.16.4`), which the dependency scan parses
correctly (verified) and checks against OSV. Exact counts depend on the ruleset and advisory database
at the time you run it, so the live test asserts structure (and only asserts Semgrep/OSV results when
those analyzers could run) rather than fixed totals. [DVWA](https://github.com/digininja/DVWA) (PHP) works
the same way, using Semgrep and the secrets detector.

## Project layout

```
secscan/
├── backend/app/          FastAPI app: api/ auth/ core/ analyzers/ normalizer/ db/ reports/ manage.py
├── frontend/             React + Vite + Tailwind + Recharts (TypeScript)
├── tests/                pytest suite, recorded tool output in fixtures/, sample vulnerable repo
├── docs/                 architecture.md · auth-and-triage.md · scoring.md · security.md · screenshots/
├── scripts/scan_repo.py  stdlib-only CLI client
├── Dockerfile · docker-compose.yml · Makefile
├── requirements.txt · requirements-dev.txt · .env.example
└── README.md
```

## Known limitations

- **Auth is basic**: local accounts managed with a CLI, three roles, no SSO/OIDC, no MFA, no per-repository access
  control, and no admin UI for users.
- Triage keys on the fingerprint, which ignores line numbers: two identical vulnerable lines in one file share one
  decision, and a decision cannot tell apart findings whose code is byte-identical.
- Cross-tool correlation needs a CWE and a line on both findings; it can merge two distinct issues that sit on the same
  line with the same CWE, and misses ones that the tools place far apart or label with unrelated CWEs.
- Semgrep taint traces appear only for taint-mode rules; `pip` is pinned to Semgrep `<1.80` (tested 1.79) because an
  open range made dependency resolution backtrack for minutes.
- **Semgrep and OSV need outbound network access.** If unreachable the scan still completes with the
  remaining analyzers and says so.
- OSV advisory details are fetched for at most 300 distinct advisories per scan; the rest are still
  reported, but with minimal information (no summary, default Medium severity).
- `requirements.txt` lines without an exact `==` pin cannot be checked; `package.json` without a
  lockfile is checked at the minimum version of each range. Dev dependencies in lockfiles are included.
- Directories such as `node_modules`, `vendor`, `dist`, and `build` are skipped everywhere. Bandit and Semgrep also
  exclude `test/` and `tests/`, while the secrets detector and dependency scanner still check them (tagging findings
  `test-code` to lower confidence).
- Context rules are name-based (`tests/`, `docs/`, `*.spec.ts`...): code that lives in a directory with
  such a name is lowered one step in confidence. Withdrawn-advisory filtering is implemented but was
  only tested against mocked OSV responses; I could not check whether the live API already omits them.
- **Upgrading:** an existing database gets any new additive columns and missing indexes automatically on startup
  (`db/session.py::ensure_columns`); old scans keep their stored scores and confidence (they are not recomputed).
  Rescan to apply new rules.
- Static analysis finds neither logic flaws nor everything; the score is a triage signal, not a certification.
- Background tasks run in-process: scans in flight when the server restarts are marked failed.
  Switching to Celery + Redis is described in [`docs/architecture.md`](docs/architecture.md).
- Frontend component tests are not included; the UI is type-checked and production-built, and the API it
  consumes is covered by the Python suite.

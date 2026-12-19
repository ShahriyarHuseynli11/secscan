# SecScan — Static Security Analysis Platform for GitHub Repositories

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-TypeScript-61DAFB?style=flat-square&logo=react&logoColor=0F172A)
![Semgrep](https://img.shields.io/badge/SAST-Semgrep_%2B_Bandit-10B981?style=flat-square)
![OSV](https://img.shields.io/badge/SCA-OSV.dev-38BDF8?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-Hardened-2496ED?style=flat-square&logo=docker&logoColor=white)

**SecScan** is a self-hosted **SAST, SCA, and secrets-detection platform** for public GitHub repositories. Paste any `https://github.com/<owner>/<repo>` URL to shallow-clone the repository into an isolated temporary workspace, run four independent static analyzers, normalize every finding into a unified CWE/OWASP schema, calculate a **0–100 security score**, and explore results through an interactive dashboard, scan diff view, triage workflow, or **JSON / CSV / PDF** reports.

> **Static analysis only:** Code from scanned repositories is never executed, imported, or built.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Analyzers & Signal Quality](#analyzers--signal-quality)
- [Security-by-Design](#security-by-design)
- [Configuration](#configuration)
- [REST API Reference](#rest-api-reference)
- [Testing](#testing)
- [Project Structure](#project-structure)
- [Documentation & Known Limitations](#documentation--known-limitations)

---

## Key Capabilities

- **Four Static Analyzers in One Pipeline:** Runs **Bandit** (Python), **Semgrep** (`p/security-audit` + `p/owasp-top-ten`), a custom **Secrets Detector** (provider regexes + Shannon entropy with automatic value redaction), and an **OSV.dev Dependency Scanner** (`requirements*.txt`, `package-lock.json`, `package.json`).
- **Unified Schema & 0–100 Scoring:** Normalizes all outputs with consistent severity, confidence, CWE, OWASP Top 10 mapping, source code snippets, remediation guidance, and line-independent fingerprints.
- **Noise Reduction & Correlation:** Automatically tags lower-confidence contexts (`test-code`, `example-code`, `dev-dependency`, `import-only`, `unpinned-range`), merges duplicate OSV advisory aliases (`CVE` / `GHSA` / `PYSEC`), correlates overlapping findings across tools, and surfaces **Semgrep taint data flows** (`source -> sink`).
- **Persistent Triage & Server-Side Policy:** Analysts can mark findings as *False Positive* or *Accepted Risk* (with reason, expiry, and audit trail) across future scans; operators can enforce server-side severity/confidence/rule policies.
- **Interactive Dashboard, Diffing & Exports:** Filterable findings table, severity/OWASP/per-file charts, side-by-side scan comparison (*New / Fixed / Unchanged*), personal API tokens, and one-click **JSON, CSV, and PDF** exports.

---

## Architecture

```mermaid
flowchart LR
    U(["Browser / CLI"]) -->|"REST /api"| API["FastAPI<br/>URL Validation · Auth · Rate Limits"]
    API -->|"BackgroundTasks"| P["Scan Pipeline"]
    API <--> DB[("SQLite")]
    P --> C["Safe Shallow Clone<br/>120s · 200 MB · Temp Dir"]
    C --> A1["Bandit"]
    C --> A2["Semgrep"]
    C --> A3["Secrets Detector"]
    C --> A4["Dependency Scan"]
    A4 -.->|"package names + versions"| OSV[("OSV.dev API")]
    A1 & A2 & A3 & A4 --> N["Normalizer & Correlator<br/>CWE · OWASP · Redaction · Taint"]
    N --> S["Policy & 0-100 Scorer"]
    S --> DB
    DB --> R["Dashboard · Diff · JSON / CSV / PDF"]
```

For sequence diagrams, data model details, and Scaling/Celery guidance, see [`docs/architecture.md`](docs/architecture.md).

---

## Quick Start

### Option 1: Docker Compose (Recommended)

`docker-compose.yml` enables authentication (`SECSCAN_AUTH_MODE=on`) and runs the container hardened (non-root, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, bounded CPU/RAM/PIDs).

```bash
git clone https://github.com/ShahriyarHuseynli11/secscan.git
cd secscan

# Build and start SecScan (bound to 127.0.0.1:8000 by default)
docker compose up --build -d

# Create the initial admin account (no default password exists)
docker compose exec secscan python -m app.manage create-user --username admin --role admin
```

- **Web UI & API:** `http://localhost:8000`
- **Swagger / ReDoc:** `http://localhost:8000/docs` and `http://localhost:8000/redoc`
- **Outbound access required:** HTTPS to `github.com`, `semgrep.dev`, and `api.osv.dev` (if Semgrep or OSV is unreachable, scans still finish with a *Partial results* banner).

### Option 2: Local Development

**Prerequisites:** Python 3.11+, `git`, and Node.js 20+ (for the React frontend).

```bash
git clone https://github.com/ShahriyarHuseynli11/secscan.git
cd secscan

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# Terminal 1 — FastAPI backend on :8000 (run from repo root)
uvicorn app.main:app --app-dir backend --reload --port 8000

# Terminal 2 — React + Vite frontend on :5173 (proxies /api -> :8000)
cd frontend && npm install && npm run dev
```

To serve the compiled React bundle directly from FastAPI as a single process:

```bash
cd frontend && npm ci && npm run build && cd ..
SECSCAN_FRONTEND_DIST=frontend/dist uvicorn app.main:app --app-dir backend --port 8000
```

---

## Usage

### Web UI Workflow

1. **Submit a Scan (`/`):** Enter a public `https://github.com/<owner>/<repo>` URL and click **Run scan**.
2. **Inspect Dashboard:** Track live progress (`queued -> cloning -> analyzing`), then review the security score gauge, severity cards, OWASP/CWE breakdown, and per-file hotspots. Clicking any card or chart filters the findings table.
3. **Investigate & Triage:** Filter findings by severity, confidence, context tag, tool, file, CWE, OWASP category, or text. Open any row to view highlighted code, taint trace (when available), remediation guidance, and a direct GitHub line link.
4. **Compare Scans:** Select any two scans of the same repository on the **History** page to view score delta and **New / Fixed / Unchanged** findings.
5. **Export & Automate:** Download **JSON, CSV, or PDF** reports directly from the scan view, or issue personal `sst_...` API tokens under **Tokens** (when auth is enabled).

### CLI Client (Zero Dependencies)

```bash
python scripts/scan_repo.py https://github.com/OWASP/NodeGoat --out reports/
```

Starts a scan, polls until completion, prints the security score and analyzer summary, and saves JSON, CSV, and PDF reports locally.

---

## Analyzers & Signal Quality

### Static Analyzers

| Analyzer | Target Scope | Details |
| :--- | :--- | :--- |
| **Bandit** | Python (`.py`) | Skipped automatically when no Python files exist; ignores `# nosec` by default for audit visibility; skips test/vendor directories |
| **Semgrep** | JS/TS, Python, Go, Java, PHP, Ruby, C#, Terraform, Dockerfiles, etc. | Uses `p/security-audit` and `p/owasp-top-ten` by default; surfaces taint-mode `source -> sink` data flows (`taint-confirmed`) |
| **Secrets Detector** | All text files | Detects AWS, GitHub, GitLab, Slack, Google, Stripe, SendGrid, and npm tokens, private keys, JWTs, DB URIs, keyword assignments, and high-entropy strings; **redacts secret values before storage** |
| **Dependency Scan (OSV)** | `requirements*.txt` (`==` pinned), `package-lock.json`, `package.json` | Sends only package names and versions to OSV.dev; labels *direct* vs. *transitive* lockfile dependency chains and suggests upgrade/override paths |

### Context-Aware Confidence Tagging

Every finding carries both **Severity** (impact if exploitable) and **Confidence** (likelihood of being actionable). Lower-risk contexts reduce confidence without silently hiding findings:

| Context Tag | Condition | Effect on Confidence |
| :--- | :--- | :--- |
| `dev-dependency` | Package used only for development/build tooling | Capped at `LOW` |
| `import-only` | Bandit flags an import rather than a dangerous invocation | Capped at `LOW` |
| `unpinned-range` | Version inferred from a `package.json` range without a lockfile | Lowered by 1 level |
| `test-code` | Located under tests, fixtures, or mocks | Lowered by 1 level |
| `example-code` | Located in examples, docs, or `*.example` files | Lowered by 1 level |

Cross-tool correlation merges overlapping findings (same file, overlapping lines, same CWE family) and raises confidence by one step. See [`docs/scoring.md`](docs/scoring.md) for the exact scoring formula.

---

## Security-by-Design

Because SecScan ingests untrusted third-party repositories, defensive controls are enforced end-to-end (full control-to-test matrix in [`docs/security.md`](docs/security.md)):

- **Strict URL Allowlisting:** Only `https://github.com/<owner>/<repo>` is accepted; clone URLs are reconstructed from validated segments to prevent SSRF, `file://`/`ssh://` schemes, userinfo tricks, and Git option injection (`--upload-pack=`).
- **Hardened Shallow Clone:** Uses `git clone --depth 1 --no-tags --single-branch --no-recurse-submodules` with hooks disabled, symlinks neutralized, a **120 s timeout**, a **200 MB disk watchdog**, and guaranteed temporary directory cleanup.
- **Safe Subprocess Execution:** Zero `shell=True` calls anywhere; analyzers execute with a scrubbed environment outside the cloned repository.
- **Output & Injection Protections:** Automatic secret redaction across all analyzers, parameterized SQL queries with allowlisted sort columns, CSV formula-injection escaping, PDF markup escaping, strict CSP headers, and per-IP rate limiting + queue caps.
- **Auth & Triage Governance:** Optional session cookies + Bearer API tokens (`sst_...`), role separation, login lockout, and auditable triage. Authentication is `off` by default for local development and `on` in Docker Compose. See [`docs/auth-and-triage.md`](docs/auth-and-triage.md).

---

## Configuration

All settings use the `SECSCAN_` prefix (see [`.env.example`](.env.example)); list variables accept JSON arrays.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECSCAN_DATABASE_URL` | `sqlite:///./data/secscan.db` | SQLAlchemy database URL |
| `SECSCAN_CLONE_TIMEOUT_SECONDS` | `120` | Maximum allowed `git clone` duration |
| `SECSCAN_CLONE_MAX_BYTES` | `209715200` | Maximum cloned repository size (200 MB) |
| `SECSCAN_ANALYZER_TIMEOUT_SECONDS` | `300` | Per-analyzer execution timeout |
| `SECSCAN_MAX_CONCURRENT_SCANS` / `_QUEUED_SCANS` | `2` / `20` | Concurrency cap and queue ceiling (`503` when full) |
| `SECSCAN_SEMGREP_CONFIGS` | `["p/security-audit","p/owasp-top-ten"]` | Semgrep registry rulesets or local rule paths |
| `SECSCAN_OSV_ENABLED` | `true` | Enable or disable OSV.dev dependency queries |
| `SECSCAN_RATE_LIMIT_SCAN` / `_EXPORT` | `5/minute` / `30/minute` | Per-IP rate limits for scanning and report export |
| `SECSCAN_CORS_ORIGINS` | `["http://localhost:5173","http://127.0.0.1:5173"]` | Allowed frontend origins |
| `SECSCAN_FRONTEND_DIST` | unset | Path to built React static bundle for single-process hosting |
| `FORWARDED_ALLOW_IPS` | localhost | Trusted reverse-proxy IPs for `X-Forwarded-For` |
| `SECSCAN_AUTH_MODE` | `off` (Compose: `on`) | Require authentication; triage endpoints require `on` |
| `SECSCAN_SESSION_HOURS` / `SECSCAN_COOKIE_SECURE` | `12` / auto | Session lifetime and explicit HTTPS `Secure` flag |
| `SECSCAN_LOGIN_MAX_FAILURES` / `_LOCKOUT_MINUTES` | `5` / `5` | Brute-force login lockout thresholds |
| `SECSCAN_TRIAGE_DEFAULT_EXPIRY_DAYS` | `90` | Default expiration for *Accepted Risk* decisions |
| `SECSCAN_POLICY_MIN_SEVERITY` / `_MIN_CONFIDENCE` | `LOW` / `LOW` | Server-side minimum reporting thresholds |
| `SECSCAN_POLICY_RULE_DENY` / `_RULE_ALLOW` | `[]` / `[]` | `tool:rule_id` policy filters (e.g. `["bandit:B101"]`) |
| `SECSCAN_BANDIT_IGNORE_NOSEC` | `true` | Ignore inline `# nosec` comments during Bandit audits |

---

## REST API Reference

| Endpoint | Purpose |
| :--- | :--- |
| `POST /api/scans` | Queue a scan (`{"url": "https://github.com/owner/repo"}`) → `202 Accepted` |
| `GET /api/scans/{id}` | Poll scan status (`queued` / `cloning` / `analyzing` / `completed` / `failed`) and metadata |
| `GET /api/scans?repo=owner/name` | List scan history, optionally filtered by repository |
| `GET /api/scans/{id}/summary` | Score, severity counts, OWASP/CWE breakdowns, and analyzer statuses |
| `GET /api/scans/{id}/findings` | Filter (`severity`, `tool`, `file`, `cwe`, `owasp`, `q`, `min_confidence`, `tag`, `triage`), sort (`sort_by`, `sort_dir`), and paginate (`limit`, `offset`) |
| `GET /api/scans/{id}/findings/{fid}` | Detailed finding view with code snippet, taint trace, and remediation |
| `GET /api/compare?base=1&target=2` | Diff two scans of the same repository (*New / Fixed / Unchanged*) |
| `GET /api/scans/{id}/report.{json,csv,pdf}` | Download scan report in JSON, CSV, or PDF format |
| `GET /api/repositories`, `GET /api/health`, `GET /api/policy` | Tracked repositories, health check, and active server policy |
| `POST /api/auth/login`, `/logout`, `GET /api/auth/me` | Session cookie auth (send `X-Requested-With: SecScan` header) |
| `GET/POST /api/auth/tokens`, `DELETE /api/auth/tokens/{id}` | Manage personal Bearer API tokens (`Authorization: Bearer sst_...`) |
| `POST/DELETE /api/scans/{id}/findings/{fid}/triage`, `GET /api/triage` | Record/reopen triage decisions and inspect audit history |

```bash
# Start a scan
curl -s -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{"url": "https://github.com/OWASP/NodeGoat"}'

# Poll status and fetch Critical/High findings
curl -s http://localhost:8000/api/scans/1
curl -s "http://localhost:8000/api/scans/1/findings?severity=CRITICAL,HIGH&limit=20"

# Export PDF report
curl -OJ http://localhost:8000/api/scans/1/report.pdf
```

---

## Testing

```bash
pip install -r requirements-dev.txt

# Offline test suite (URL validation, clone limits, parsers, normalizer, scoring, triage, API, exports)
make test          # or: pytest

# Line coverage report
make cov           # or: pytest -o addopts="" --cov=app --cov-report=term-missing

# Opt-in live end-to-end scan against OWASP/NodeGoat (requires internet access)
make test-live     # or: SECSCAN_RUN_NETWORK_TESTS=1 pytest tests/test_live_nodegoat.py -s
```

The automated test suite includes **618 test cases (~97% backend line coverage)** covering hostile URL fuzzing, clone watchdogs, recorded Bandit/Semgrep outputs, ReDoS timing checks on secret regexes, mocked OSV responses, scan diffing, exports, and a full pipeline run against an intentionally vulnerable fixture repository (`tests/fixtures/sample_repo`).

---

## Project Structure

```text
secscan/
├── backend/app/
│   ├── analyzers/        # bandit_runner, semgrep_runner, secrets_detector, dependency_scan
│   ├── api/              # scans, findings, reports, auth, triage, schemas, rate limiter
│   ├── auth/             # password hashing, session/token service, role dependencies
│   ├── core/             # url_validator, cloner, pipeline, correlate, policy, scoring, compare
│   ├── normalizer/       # parsers, cwe_owasp_map, context tags, snippets, remediation
│   ├── db/               # SQLAlchemy models, CRUD, additive startup migrations
│   ├── reports/          # JSON, CSV (formula-safe), and PDF exporters
│   └── manage.py         # CLI user administration
├── frontend/             # React + TypeScript + Vite + Tailwind + Recharts dashboard
├── scripts/scan_repo.py  # Dependency-free CLI scan & export client
├── tests/                # pytest suite, recorded tool fixtures, sample vulnerable repo
├── docs/                 # architecture.md, auth-and-triage.md, scoring.md, security.md
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── .env.example
```

---

## Documentation & Known Limitations

**Further Documentation:** [`docs/architecture.md`](docs/architecture.md) · [`docs/security.md`](docs/security.md) · [`docs/scoring.md`](docs/scoring.md) · [`docs/auth-and-triage.md`](docs/auth-and-triage.md)

**Scope & Limitations:**
- **Authentication:** Local CLI-managed accounts with role separation (`viewer`, `analyst`, `admin`), without SSO/OIDC, MFA, or per-repository ACLs. Place behind HTTPS and a VPN/SSO proxy for sensitive deployments.
- **In-Process Execution:** Background scans run in-process via FastAPI `BackgroundTasks`; scans active during a server restart are marked failed. (Migration path to Celery + Redis is documented in [`docs/architecture.md`](docs/architecture.md).)
- **Analyzer Constraints:** Semgrep and OSV require outbound HTTPS (`semgrep.dev`, `api.osv.dev`); `requirements.txt` requires exact `==` pins; OSV fetches full details for up to 300 distinct advisories per scan (overflow advisories are still reported with minimal metadata).
- **Static Analysis Scope:** Static analyzers do not detect runtime business-logic flaws; treat the 0–100 score as a prioritization signal rather than a security certification.

# Architecture

## Components

```mermaid
flowchart LR
    U([User / Browser]) -->|HTTPS| SPA[React SPA<br/>served by FastAPI]
    SPA -->|REST /api| API[FastAPI<br/>validation, rate limit, CORS]
    API -->|Scan worker pool| PIPE[Scan pipeline<br/>run_scan]
    API <-->|SQLAlchemy| DB[(SQLite<br/>repositories / scans / findings)]
    PIPE --> CLONE[Safe cloner<br/>git --depth 1, 120 s, 200 MB]
    CLONE --> TMP[/Temp dir<br/>deleted after scan/]
    TMP --> LANG[Language detection]
    LANG --> A1[Bandit<br/>Python]
    LANG --> A2[Semgrep<br/>p/security-audit + p/owasp-top-ten]
    LANG --> A3[Secrets detector<br/>regex + entropy]
    LANG --> A4[Dependency scan<br/>requirements.txt / package*.json]
    A4 -.->|names + versions only| OSV[(OSV.dev API)]
    A1 & A2 & A3 & A4 --> NORM[Normalizer<br/>one schema, CWE → OWASP, redaction, fix advice]
    NORM --> SCORE[Scoring 0-100]
    SCORE --> DB
    DB --> REP[Reports<br/>JSON / CSV / PDF]
```

## Scan lifecycle

```mermaid
sequenceDiagram
    participant UI as Browser
    participant API as FastAPI
    participant BG as Background task
    participant DB as SQLite
    UI->>API: POST /api/scans {url}
    API->>API: validate URL (github.com only), rate limit
    API->>DB: repository + scan (queued)
    API-->>UI: 202 {scan id}
    API->>BG: run_scan(scan_id)
    loop every 1.5 s
        UI->>API: GET /api/scans/{id}
        API-->>UI: status (queued / cloning / analyzing)
    end
    BG->>BG: clone → detect languages → 4 analyzers in parallel
    BG->>BG: normalize, redact, dedupe, score
    BG->>DB: findings + counters, status = completed
    UI->>API: GET /summary, /findings?…, /report.pdf
```

## Module map (`backend/app`)

| Module | Responsibility |
|---|---|
| `core/url_validator.py` | Strict `https://github.com/<owner>/<repo>` parsing; clone URL is *rebuilt* from validated parts |
| `core/cloner.py` | Hardened shallow clone, time + size watchdog, cleanup, symlink/`.git` stripping |
| `core/language_detect.py` | Extension-based detection, the one safe file walker (no symlinks, skips vendored dirs) |
| `core/pipeline.py` | Orchestration, failure isolation, dedicated bounded scan worker pool, finding cap |
| `core/correlate.py` | Cross-tool deduplication (same file, overlapping lines, same CWE family) |
| `core/policy.py` | Server-side allow/deny lists and minimum severity/confidence enforcement |
| `core/scoring.py`, `core/compare.py` | Score formula; fingerprint-based scan diff (aware of merged fingerprints) |
| `core/secret_patterns.py` | Secret regexes shared by the detector and snippet redaction |
| `analyzers/*` | Bandit, Semgrep, secrets detector, OSV dependency scan; hardened subprocess runner in `base.py` |
| `normalizer/*` | Unified schema, tool-output parsers, context tags/confidence (`context.py`), CWE→OWASP map, remediation advice, snippet extraction |
| `auth/*`, `manage.py` | scrypt passwords, session/API-token management, RBAC/CSRF FastAPI dependencies, operator CLI |
| `db/*` | Models, sessions (WAL, foreign keys, additive auto-migration), CRUD with whitelisted sorting & triage |
| `api/*` | Routers (`scans`, `findings`, `reports`, `auth`, `triage`), response schemas, batched triage serialization (`serialize.py`), rate limiter |
| `reports/*` | JSON, CSV (formula-injection safe), PDF (markup-escaped) |

## Data model

```mermaid
erDiagram
    REPOSITORY ||--o{ SCAN : has
    REPOSITORY ||--o{ TRIAGE_DECISION : tracks
    SCAN ||--o{ FINDING : contains
    USER ||--o{ SESSION : owns
    USER ||--o{ API_TOKEN : owns
    REPOSITORY { int id PK
        string key UK "lower(owner/name)"
        string owner
        string name
        string url }
    SCAN { int id PK
        string status "queued|cloning|analyzing|completed|failed"
        string commit_sha
        int files_scanned
        json languages
        json analyzer_results
        json policy
        int critical_count
        int high_count
        int medium_count
        int low_count
        int suppressed_count
        int score
        int raw_score
        datetime triage_computed_at }
    FINDING { int id PK
        string tool "bandit|semgrep|secrets|osv"
        string rule_id
        string severity
        string cwe
        string owasp
        string file
        int line
        text code_snippet
        text remediation
        string confidence
        json tags
        json trace
        json corroboration
        json merged_fingerprints
        int triage_decision_id
        string fingerprint }
    USER { int id PK
        string username UK
        string role "viewer|analyst|admin"
        bool disabled }
    SESSION { string token_hash PK
        int user_id FK
        datetime expires_at }
    API_TOKEN { int id PK
        int user_id FK
        string name
        string token_hash UK
        datetime expires_at
        datetime revoked_at }
    TRIAGE_DECISION { int id PK
        int repository_id FK
        string group_key
        string fingerprint
        string status "false_positive|accepted_risk"
        text reason
        string created_by
        datetime expires_at
        datetime revoked_at }
```

## Normalized finding schema

| Field | Notes |
|---|---|
| `id` | Database id |
| `tool`, `rule_id` | Origin of the finding (e.g. `bandit` / `B602`) |
| `severity` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` (per-tool mapping in `normalizer/parsers.py`) |
| `cwe` | Normalised to `CWE-<n>` |
| `owasp` | OWASP Top 10 **2021** label; rule metadata first, CWE mapping as fallback; 2017 tags are converted |
| `file`, `line`, `end_line` | Repo-relative POSIX path; never an absolute host path |
| `code_snippet`, `snippet_start_line` | Flagged lines plus two lines of context, credentials redacted |
| `description`, `remediation` | Tool message and fix advice (rule → CWE → OWASP → generic) |
| `confidence` | `HIGH` / `MEDIUM` / `LOW`: how likely the finding is real and relevant (adjusted by context tags) |
| `trace` | Semgrep taint steps `[{kind: source\|propagation\|sink, file, line, code}]` |
| `corroboration` | other tools that reported the same issue `[{tool, rule_id, severity}]` |
| `tags` | Context signals: `dev-dependency`, `import-only`, `unpinned-range`, `test-code`, `example-code`, `corroborated`, `taint-confirmed`, `transitive-dependency` (see `docs/scoring.md`) |
| `references`, `fingerprint` | Fingerprint = hash(tool, rule, file, normalised matched code) – **no line number** |

## Pipeline order

`clone → detect languages → 4 analyzers in parallel → dedupe → policy allow/deny → correlate across tools →
context adjustments (tags → confidence) → policy min severity/confidence → cap → score → store → apply existing triage decisions`

## Auth and triage tables

`users`, `sessions` (SHA-256 of the cookie), `api_tokens` (SHA-256 of the token) and `triage_decisions`
(repository + fingerprint, status, reason, who/when, expiry, revocation; never deleted). Each finding carries a
`triage_decision_id` resolved over *all* its fingerprints, and each scan keeps `score` (open), `raw_score`,
`suppressed_count` and the `policy` it ran under. See `docs/auth-and-triage.md`.

## Database upgrades

`create_all` never alters existing tables, so `db/session.py::ensure_columns` adds any model column
that is missing from an older database file at startup (additive, default-valued columns only).
Old scans keep the scores and confidences they were stored with; they are not recomputed. For
anything beyond additive changes, introduce Alembic migrations.

## Scan comparison

Two completed scans of the same repository are compared with fingerprints, so code that merely
moved is *unchanged*. Identical findings within one file get an occurrence index, so removing one of
three copy-pasted vulnerable lines shows as exactly one *fixed* finding.

## Moving to Celery + Redis

`pipeline.run_scan(scan_id, parsed)` is the only entry point used by the API (scheduled on a dedicated
bounded scan worker pool via `pipeline.submit_scan`). To scale out across processes, wrap `run_scan` in a
Celery task and replace `submit_scan(...)` in `api/scans.py` with `.delay(...)`.
Switch SQLite for PostgreSQL by changing `SECSCAN_DATABASE_URL` (SQLAlchemy is used throughout).

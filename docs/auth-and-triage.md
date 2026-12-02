# Authentication, triage and policy

## Authentication modes

`SECSCAN_AUTH_MODE` is `off` (default, for local use) or `on`.

| | `off` | `on` |
|---|---|---|
| Read results / start scans | open to everyone who can reach the API | needs a signed-in user |
| **Triage** (suppress a finding) | **refused (HTTP 403)** | analyst or admin only |
| Docker Compose default | | **on** |

Even in `off` mode nobody can suppress findings: a decision must be attributable to a person.
**Do not expose an `off` instance to an untrusted network.**

### Roles

| Role | Can |
|---|---|
| `viewer` | read scans, findings, reports, triage decisions |
| `analyst` | + start scans, + triage findings |
| `admin` | same as analyst today (user management is done on the server with the CLI) |

### Creating users (operator CLI)

There is deliberately **no HTTP endpoint that creates users**; accounts are created on the server:

```bash
# Run from the repository root so .env and ./data/secscan.db match uvicorn --app-dir backend:
PYTHONPATH=backend python -m app.manage create-user --username alice --role analyst   # prompts twice
PYTHONPATH=backend python -m app.manage list-users
PYTHONPATH=backend python -m app.manage set-role --username alice --role admin
PYTHONPATH=backend python -m app.manage set-password --username alice                 # revokes sessions & API tokens
PYTHONPATH=backend python -m app.manage disable-user --username alice                 # blocks login, revokes sessions & tokens
PYTHONPATH=backend python -m app.manage list-tokens --username alice
PYTHONPATH=backend python -m app.manage revoke-tokens --username alice
# Docker:
docker compose exec secscan python -m app.manage create-user --username admin --role admin
```

Passwords are never accepted on the command line (use the prompt, or `--password-stdin` in scripts),
must be 12-256 characters, and are stored as salted **scrypt** hashes.

### How a caller authenticates

* **Browser**: `POST /api/auth/login` sets an **HttpOnly, SameSite=Strict** session cookie (`Secure` when served
  over HTTPS or `SECSCAN_COOKIE_SECURE=true`). Sessions last `SECSCAN_SESSION_HOURS` (12) and only a SHA-256 of the
  cookie value is stored, so a database leak does not leak sessions.
* **CSRF**: requests that change state *and* use the cookie must send `X-Requested-With: SecScan`. A cross-site
  form cannot set that header, and the SPA sends it on every call.
* **Scripts / CI**: create an API token from the **Tokens** page in a signed-in browser session (or via
  `POST /api/auth/tokens`, shown once; optional expiry) and send `Authorization: Bearer sst_...`. Tokens inherit the
  owner's role, can be revoked (`DELETE /api/auth/tokens/{id}` or `manage.py revoke-tokens`), cannot create other
  tokens, and are revoked automatically when the password is changed or the account is disabled. The CLI client takes
  `SECSCAN_TOKEN` (or `--token`).
* **Brute force**: 10 login attempts/minute/IP, and an account locks for 5 minutes after 5 failures. Unknown users,
  wrong passwords, locked and disabled accounts all return the **same** `401` message, and take the same time.

## Triage

A *triage decision* says a finding is a **false positive** or an **accepted risk**, with a mandatory reason
(10-1000 characters).

* **Stored on the server**, per repository, keyed by the finding's fingerprint. It is never read from, or written to,
  the scanned repository, so a malicious repo cannot hide its own findings.
* The fingerprint ignores line numbers, so a decision **survives unrelated edits**, and applies to **every scan of
  that repository**: old scans, and future scans from the moment they finish.
* Triaged findings are **excluded from the open counts, the charts and the score**. The scan shows both numbers:
  `score` (open findings) and `raw_score` (as detected). `total_findings` still counts everything, and nothing is
  deleted: the findings table has an *Open / Triaged / All* switch.
* **Accepted risks expire** (default `SECSCAN_TRIAGE_DEFAULT_EXPIRY_DAYS` = 90, or 1-365 days chosen per decision) and
  the finding reopens, so risks get re-reviewed. False positives do not expire unless you choose.
* **Audit trail**: decisions are never deleted. Revoking sets `revoked_at/by`; replacing a decision revokes the old one.
  `GET /api/triage?repo=owner/name&include_inactive=true` lists everything with who, when and why.
* **Merged findings** (confirmed by several tools) record one row per original fingerprint, so a decision still
  matches if one of the tools is unavailable in a later scan.
* Decisions are scoped to one repository: the same code in another repository is unaffected.

| Endpoint | Needs |
|---|---|
| `POST /api/scans/{id}/findings/{fid}/triage` `{status, reason, expires_in_days?}` | analyst, auth on |
| `DELETE /api/scans/{id}/findings/{fid}/triage` | analyst, auth on |
| `GET /api/triage?repo=owner/name[&include_inactive=true]` | viewer |
| `GET /api/scans/{id}/findings?triage=open\|suppressed\|all` | viewer |

## Scan policy (operator-owned)

Server settings that control what a scan keeps. They are **never read from the scanned repository**.

| Setting | Default | Effect |
|---|---|---|
| `SECSCAN_POLICY_MIN_SEVERITY` | `LOW` | drop findings below this severity |
| `SECSCAN_POLICY_MIN_CONFIDENCE` | `LOW` | drop findings below this confidence (after context adjustment) |
| `SECSCAN_POLICY_RULE_DENY` | `[]` | JSON list of `tool:rule_id` patterns to drop, e.g. `["bandit:B101","secrets:high-entropy-string"]` |
| `SECSCAN_POLICY_RULE_ALLOW` | `[]` | if non-empty, keep **only** matching rules (deny wins) |
| `SECSCAN_BANDIT_IGNORE_NOSEC` | `true` | `true`: `# nosec` comments do not hide findings (audit view); `false`: honour them |

Patterns use `fnmatch` over `tool:rule_id`, case-insensitive (`semgrep:*.audit.*`). Nothing is dropped
silently: each scan records "Server policy hid N finding(s) (deny list: 3, below min severity HIGH: 4)" and a
snapshot of the policy it ran under (`GET /api/policy` shows the active one). Deny and allow lists run *before*
correlation, so a denied rule cannot corroborate another finding.

## Cross-tool correlation and data flow

* Findings from **different tools** in the same file, on overlapping lines (±1), with the same CWE or a CWE of the
  same family (hard-coded credentials CWE-259/321/798, command injection 77/78, XSS 79/80, code injection 94/95) are
  merged into one finding: *confirmed by N tools*. The most severe one (ties: Bandit, Semgrep, secrets) is kept, the others
  are listed under *Also reported by*, and confidence rises one step. OSV findings never correlate.
* **Semgrep taint traces**: for taint-mode rules, the finding shows the path from attacker-controlled **source**,
  through intermediate variables, to the **sink**, and gains the `taint-confirmed` tag (confidence +1). Requires
  rules that use `mode: taint` and Semgrep >= 1.x with `--dataflow-traces` (tested with 1.79).
* **Dependencies**: each lockfile package is tagged *direct* or *transitive*; transitive findings explain which direct
  dependency pulled them in (`express > body-parser > qs`, name-level and therefore approximate) and how to fix it.

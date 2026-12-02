# Security model of SecScan itself

The tool clones and parses **untrusted** repositories, so it is built as if every input were hostile.

| Requirement | Control | Where | Tested in |
|---|---|---|---|
| Only public github.com repos; no SSRF / command injection | Strict regex on `https://github.com/<owner>/<repo>`, URL **rebuilt** from parsed parts; no other host, scheme, port, userinfo, query or extra path | `core/url_validator.py` | `test_url_validator.py` (52 cases), `test_api.py` |
| No option injection into git | Clone URL follows `--`; repo names starting with `-` are rejected | `core/cloner.py` | `test_cloner.py` |
| Never execute scanned code | Static tools only (Bandit uses `ast`, Semgrep is a pattern matcher, parsers read text/JSON); no install, no import, no build | `analyzers/*` | `test_analyzers.py` |
| No hooks / submodules / LFS / symlink escapes | `core.hooksPath=/dev/null`, `protocol.allow=never` except HTTPS, `--no-recurse-submodules`, LFS smudge off, `core.symlinks=false`, symlinks deleted and never followed | `core/cloner.py`, `core/language_detect.py` | `test_cloner.py`, `test_language_detect.py` |
| Size / time limits | 120 s wall-clock and 200 MB disk watchdog kill the whole git process group; tools have their own timeout and output cap | `core/cloner.py`, `analyzers/base.py` | `test_cloner.py`, `test_analyzers.py` |
| Clones are deleted | Context manager always removes the temp dir (success, failure, crash) | `core/cloner.py`, `core/pipeline.py` | `test_cloner.py`, `test_pipeline.py` |
| No `shell=True`, sanitised input | Every subprocess uses an argument list; scrubbed environment (no inherited tokens), throw-away `HOME`, cwd is never the repo | `analyzers/base.py` | `test_analyzers.py` |
| Rate limiting | `slowapi`: 5 scans/min and 30 exports/min per client IP, HTTP 429 + `Retry-After`; global queue cap (HTTP 503); duplicate scans of one repo are coalesced | `api/*` | `test_api.py`, `test_reports.py` |
| Credentials found in repos are not re-published | Secrets are redacted (short prefix only) across multi-secret lines, single-line PEMs, long lines, snippets, autofixes, messages and fingerprints, for **every** analyzer | `core/secret_patterns.py`, `analyzers/secrets_detector.py`, `normalizer/parsers.py` | `test_secrets_detector.py`, `test_parsers.py`, `test_pipeline.py` |
| Hostile regex input (ReDoS) | Bounded quantifiers, anchored tail patterns, 1000-char line cap | `core/secret_patterns.py` | `test_secrets_detector.py` (timing test) |
| SQL injection | SQLAlchemy parameters only; sort columns come from a whitelist; LIKE wildcards escaped | `db/crud.py` | `test_db.py`, `test_api.py` |
| XSS | React escapes all text; code is rendered as text nodes; reference links must be `http(s)`; strict CSP (`script-src 'self'`) | `frontend/`, `main.py` | `test_api.py` (headers) |
| Export injection | CSV cells starting with `= + - @` are neutralised; PDF text is XML-escaped and Latin-1 safe | `reports/*` | `test_reports.py` |
| Path traversal | Snippet reader and SPA file server resolve paths and verify they stay inside the root | `normalizer/snippets.py`, `main.py` | `test_normalizer.py`, `test_api.py` |
| Failure ≠ clean bill of health | A failed analyzer (including Semgrep exiting non-zero with valid-looking JSON) is recorded and shown as *Partial results* | `analyzers/semgrep_runner.py`, UI | `test_analyzers.py`, `test_pipeline.py` |
| Only authorised people can suppress findings | Triage needs an **authenticated analyst**; refused outright when auth is off; decisions are stored server-side per repository, never in the scanned repo | `auth/deps.py`, `api/triage.py` | `test_triage.py`, `test_auth.py` |
| Account security | scrypt password hashes; 12+ char passwords; hashed sessions and tokens; HttpOnly + SameSite=Strict cookies; CSRF header on cookie writes; lockout + login rate limit; uniform login errors; no HTTP user-creation endpoint | `auth/*`, `api/auth.py`, `manage.py` | `test_auth.py` |
| Operators control the rules, repos don't | Allow/deny lists, thresholds and `# nosec` come only from server settings; repo `.bandit` / `.semgrepignore` files are stripped, Bandit uses an empty `--ini`, and Semgrep runs with `--disable-nosem` | `core/policy.py`, `core/cloner.py`, `analyzers/*` | `test_policy.py`, `test_analyzers.py` |
| Privacy to third parties | The OSV request carries only package names and versions | `analyzers/dependency_scan.py` | `test_dependency_scan.py` |

## Not covered – read before deploying publicly

* **Authentication is optional and off by default for local use** (`SECSCAN_AUTH_MODE=on` enables it; Docker Compose
  enables it). With it off, anyone who can reach the API can start scans and read every result (triage is still refused).
  There is no SSO/OIDC and no per-repository permissions: every signed-in user sees every scan. Put the service behind
  HTTPS (and a VPN or SSO proxy for sensitive use), and set `SECSCAN_COOKIE_SECURE=true`.
* **Parsers are attack surface.** Bandit, Semgrep and the git client process attacker-controlled files.
  Run the container with the supplied hardening (non-root, read-only root, no capabilities, resource
  limits) and keep dependencies updated.
* **Rate limiting is per IP.** Behind a reverse proxy set `FORWARDED_ALLOW_IPS` to the proxy's address only,
  otherwise all clients share one bucket (or, if over-trusted, clients can spoof their address).
* **Public data only.** Private repositories are not supported (no credentials are ever used).
* The 120 s clone limit bounds time; very wide repositories are further bounded by the 20 000-file cap
  and the 5 000-findings-per-scan cap.

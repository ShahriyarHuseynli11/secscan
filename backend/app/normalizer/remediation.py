"""Fix advice. Lookup order: tool rule -> CWE -> OWASP category -> generic."""
from __future__ import annotations

import re

# Bandit test ids that deserve more specific advice than their CWE gives.
RULE_REMEDIATION: dict[str, str] = {
    "B101": "Do not rely on `assert` for runtime checks - it is removed under `python -O`. Raise explicit exceptions instead.",
    "B102": "Avoid `exec()` on dynamic input. Use a safe parser or a dispatch table of allowed operations.",
    "B105": "Remove the hard-coded password. Load it from an environment variable or a secrets manager and rotate the exposed value.",
    "B106": "Remove the hard-coded password argument. Load it from an environment variable or a secrets manager and rotate the exposed value.",
    "B107": "Remove the hard-coded default password. Require the caller to provide it from a secure source.",
    "B108": "Create temp files with `tempfile.mkstemp()` / `tempfile.TemporaryDirectory()` instead of fixed `/tmp` paths.",
    "B110": "Do not silently swallow exceptions. Catch specific exceptions and log or handle them.",
    "B113": "Always pass a `timeout=` to `requests` calls to avoid hanging connections.",
    "B201": "Never run Flask with `debug=True` in production; it exposes an interactive debugger (remote code execution).",
    "B301": "Do not unpickle untrusted data. Use a safe format such as JSON, or sign and verify the data before loading.",
    "B303": "MD5/SHA-1 are broken. Use SHA-256 or better; for passwords use bcrypt, scrypt or Argon2.",
    "B304": "Use a modern cipher mode (e.g. AES-GCM) from the `cryptography` package instead of weak ciphers/modes.",
    "B307": "Replace `eval()` with `ast.literal_eval()` or a purpose-built parser.",
    "B311": "`random` is not cryptographically secure. Use the `secrets` module for tokens, keys and passwords.",
    "B324": "Use SHA-256 or better (`hashlib.sha256`). For password storage use bcrypt, scrypt or Argon2.",
    "B501": "Never disable TLS verification (`verify=False`). Fix the certificate chain or pin a CA bundle instead.",
    "B506": "Use `yaml.safe_load()` instead of `yaml.load()` for untrusted input.",
    "B602": "Avoid `shell=True`. Pass an argument list to `subprocess` and validate/allow-list user-controlled values.",
    "B603": "Make sure arguments passed to `subprocess` are not attacker-controlled; use an allow-list.",
    "B605": "Avoid shell invocation through `os.system`/`os.popen`; use `subprocess` with an argument list.",
    "B608": "Use parameterised queries (`cursor.execute(sql, params)`) rather than string-built SQL.",
    "B701": "Enable autoescaping in Jinja2 (`autoescape=True` or `select_autoescape()`) to prevent XSS.",
}

CWE_REMEDIATION: dict[str, str] = {
    "CWE-20": "Validate all input against an allow-list of expected type, length, format and range on the server side.",
    "CWE-22": "Never build file paths from user input directly. Canonicalise the path and verify it stays inside an allowed base directory.",
    "CWE-77": "Do not build commands from untrusted input. Use APIs that take arguments as lists and validate against an allow-list.",
    "CWE-78": "Avoid invoking a shell. Use argument-list APIs (e.g. `subprocess.run([...])`, `execFile`) and allow-list user-controlled values.",
    "CWE-79": "Contextually encode output (HTML, attribute, JS, URL) or use a framework that auto-escapes. Add a strict Content-Security-Policy.",
    "CWE-89": "Use parameterised queries / prepared statements or an ORM. Never concatenate user input into SQL.",
    "CWE-90": "Escape LDAP special characters and use parameterised LDAP filters.",
    "CWE-94": "Do not evaluate dynamic code built from user input. Use safe parsers or a restricted expression language.",
    "CWE-95": "Never pass user-controlled strings to `eval`-like functions; use a safe parser such as JSON.parse or ast.literal_eval.",
    "CWE-113": "Strip CR/LF from values placed into HTTP headers.",
    "CWE-117": "Sanitise newlines and control characters in data before writing it to logs.",
    "CWE-200": "Return only the data the caller needs. Remove stack traces, internal paths and secrets from responses.",
    "CWE-250": "Run with the minimum privileges required; drop root.",
    "CWE-259": "Remove hard-coded passwords from source. Use a secrets manager or environment variables and rotate the credential.",
    "CWE-284": "Enforce authorization checks on the server for every request, defaulting to deny.",
    "CWE-295": "Enable certificate and hostname verification for all TLS connections.",
    "CWE-297": "Verify the certificate hostname when establishing TLS connections.",
    "CWE-306": "Require authentication for sensitive functionality and endpoints.",
    "CWE-311": "Encrypt sensitive data in transit (TLS) and at rest.",
    "CWE-319": "Use HTTPS/TLS for all sensitive traffic; avoid plain HTTP, FTP and Telnet.",
    "CWE-326": "Use strong key sizes (RSA >= 2048, AES >= 128) and modern algorithms.",
    "CWE-327": "Replace broken or weak algorithms (MD5, SHA-1, DES, RC4) with vetted modern ones such as AES-GCM and SHA-256.",
    "CWE-328": "Use a strong hash (SHA-256+). For passwords use bcrypt, scrypt or Argon2.",
    "CWE-330": "Use a cryptographically secure random generator (`secrets`, `crypto.randomBytes`, `SecureRandom`).",
    "CWE-338": "Use a cryptographically secure random generator (`secrets`, `crypto.randomBytes`, `SecureRandom`).",
    "CWE-345": "Verify integrity/authenticity of data (signatures, MACs) before trusting it.",
    "CWE-352": "Protect state-changing requests with anti-CSRF tokens and SameSite cookies.",
    "CWE-377": "Create temporary files with secure APIs (`mkstemp`, `TemporaryFile`) that use unpredictable names and safe permissions.",
    "CWE-400": "Add limits (size, rate, timeouts) to resource-consuming operations.",
    "CWE-434": "Validate file type by content, restrict extensions, store uploads outside the web root, and randomise file names.",
    "CWE-502": "Do not deserialize untrusted data with native serializers (pickle, yaml.load, ObjectInputStream). Use JSON with schema validation.",
    "CWE-521": "Enforce a strong password policy and check against breached-password lists.",
    "CWE-532": "Never log secrets, tokens or personal data. Mask sensitive fields.",
    "CWE-601": "Validate redirect targets against an allow-list of relative paths or trusted hosts.",
    "CWE-611": "Disable external entities and DTDs in XML parsers (or use `defusedxml`).",
    "CWE-614": "Set the `Secure` flag on session cookies so they are only sent over HTTPS.",
    "CWE-639": "Check that the authenticated user owns or may access the referenced object on every request.",
    "CWE-693": "Enable the missing protection mechanism and review security headers/settings.",
    "CWE-703": "Handle exceptional conditions explicitly instead of ignoring them.",
    "CWE-732": "Apply least-privilege file permissions (e.g. 0600 for secrets, never world-writable).",
    "CWE-776": "Disable or limit entity expansion in XML parsers.",
    "CWE-798": "Remove hard-coded credentials from source. Load them from environment variables or a secrets manager and rotate the exposed value.",
    "CWE-862": "Add an authorization check before performing the action.",
    "CWE-863": "Fix the authorization logic so every access decision is evaluated against the user's actual permissions.",
    "CWE-915": "Allow-list the fields that may be bulk-assigned from user input (avoid mass assignment).",
    "CWE-918": "Validate and allow-list outbound URLs/hosts; block internal address ranges and disable redirects.",
    "CWE-942": "Restrict CORS to specific trusted origins; never reflect arbitrary origins with credentials.",
    "CWE-1004": "Set the `HttpOnly` flag on cookies that don't need to be read by JavaScript.",
    "CWE-1333": "Avoid catastrophic-backtracking regexes; bound input length or use a linear-time engine.",
}

OWASP_REMEDIATION: dict[str, str] = {
    "A01": "Deny access by default and enforce authorization checks on the server for every request.",
    "A02": "Use modern, vetted cryptography, protect keys, and encrypt sensitive data in transit and at rest.",
    "A03": "Treat all input as untrusted: use parameterised APIs and context-aware output encoding.",
    "A04": "Apply secure design patterns: threat-model the feature and add abuse-case tests.",
    "A05": "Harden configuration: disable debug features, remove defaults, and review security headers.",
    "A06": "Upgrade the affected dependency to a patched version and automate dependency updates.",
    "A07": "Use a proven authentication framework, enforce MFA where possible, and protect session handling.",
    "A08": "Verify integrity of code, updates and serialized data (signatures, trusted sources).",
    "A09": "Log security-relevant events without sensitive data and alert on suspicious activity.",
    "A10": "Allow-list outbound destinations and block requests to internal address ranges.",
}

GENERIC = (
    "Review this code path against the linked references, validate untrusted input, "
    "and apply the principle of least privilege."
)

_OWASP_NUM = re.compile(r"^A(\d{2})")


def remediation_for(
    *,
    rule_id: str | None = None,
    cwe: str | None = None,
    owasp: str | None = None,
    fix: str | None = None,
) -> str:
    """Return actionable fix advice. ``fix`` is a tool-provided autofix suggestion, if any."""
    base = None
    if rule_id and rule_id in RULE_REMEDIATION:
        base = RULE_REMEDIATION[rule_id]
    elif cwe and cwe in CWE_REMEDIATION:
        base = CWE_REMEDIATION[cwe]
    elif owasp:
        m = _OWASP_NUM.match(owasp)
        if m and f"A{m.group(1)}" in OWASP_REMEDIATION:
            base = OWASP_REMEDIATION[f"A{m.group(1)}"]
    base = base or GENERIC
    if fix:
        return f"{base}\n\nSuggested change: {fix.strip()}"[:2000]
    return base

"""Secrets detector tests. Token-shaped strings are assembled at runtime so the repository
itself never contains values that GitHub push-protection / secret scanners would flag."""
import time

import pytest

from app.analyzers.base import AnalysisContext
from app.analyzers.secrets_detector import (
    SecretsAnalyzer, is_placeholder, redact, scan_text, shannon_entropy,
)
from app.config import Settings
from app.core.language_detect import detect_languages
from app.normalizer.schema import Severity

GH = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"          # 36 chars after prefix
AWS_ID = "AK" + "IA" + "QWERTYUIOP123456"[:16]
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "QWERTY0123"        # 40 chars
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
SLACK = "xox" + "b-" + "123456789012-abcdefghijklmnop"
GOOGLE = "AI" + "za" + "SyA-1234567890abcdefghijklmnopqrstu"


def rules(findings):
    return [f.rule_id for f in findings]


@pytest.mark.parametrize(
    "line,rule,severity",
    [
        (f'token = "{GH}"', "github-token", Severity.CRITICAL),
        (f"key_id = '{AWS_ID}'", "aws-access-key-id", Severity.HIGH),
        (f'aws_secret_access_key = "{AWS_SECRET}"', "aws-secret-access-key", Severity.CRITICAL),
        (f'STRIPE = "{STRIPE}"', "stripe-live-key", Severity.CRITICAL),
        (f'SLACK_TOKEN="{SLACK}"', "slack-token", Severity.HIGH),
        (f'const k = "{GOOGLE}";', "google-api-key", Severity.HIGH),
        ("-----BEGIN RSA PRIVATE KEY-----", "private-key", Severity.CRITICAL),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-key", Severity.CRITICAL),
        ('url = "postgres://admin:Tr0ub4dor&3@db.example.org:5432/app"', "db-connection-password", Severity.HIGH),
        ("auth = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'", "jwt", Severity.MEDIUM),
    ],
)
def test_provider_rules(line, rule, severity):
    found = scan_text(line + "\n", "src/app.py", ".py")
    assert rule in rules(found)
    hit = next(f for f in found if f.rule_id == rule)
    assert hit.severity is severity
    assert hit.cwe == "CWE-798" and hit.owasp.startswith("A07")
    assert hit.line == 1 and hit.file == "src/app.py"
    assert "rotate" in hit.remediation.lower()


def test_secret_values_are_redacted_everywhere():
    for secret, line in [(GH, f'token = "{GH}"'), (STRIPE, f'k = "{STRIPE}"'),
                         ("Sup3rS3cretPassw0rd!", 'DB_PASSWORD = "Sup3rS3cretPassw0rd!"')]:
        f = scan_text(line, "a.py", ".py")[0]
        blob = " ".join([f.code_snippet, f.description, f.title, f.fingerprint])
        assert secret not in blob
        assert secret[:4] in f.code_snippet  # only a short prefix survives
        assert "****" in f.code_snippet


def test_hardcoded_password_detection_and_severity():
    f = scan_text('DB_PASSWORD = "Sup3rS3cretPassw0rd!"', "a.py", ".py")
    assert rules(f) == ["hardcoded-password"] and f[0].severity is Severity.HIGH
    weak = scan_text('password = "aaabbb"', "a.py", ".py")
    assert rules(weak) == [] or weak[0].severity is Severity.MEDIUM  # low entropy, either skipped or MEDIUM


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme"',
        'password = "<your-password>"',
        'password = "${DB_PASSWORD}"',
        'api_key = "your_api_key_here"',
        'secret = os.environ["SECRET"]',
        'token = process.env.TOKEN',
        'password = "xxxxxxxx"',
        'password = "********"',
        'SECRET = "{{ secret }}"',
        'token = "https://example.com/callback"',
        f'key = "AKIAIOSFODNN7EXAMPLE"',  # AWS documentation sample
        'password = request.form["password"]',
        "x = 1",
    ],
)
def test_placeholders_and_non_secrets_ignored(line):
    assert scan_text(line, "a.py", ".py") == []


def test_unquoted_values_only_in_config_files():
    line = "API_SECRET_KEY=k8Jd93hFs02nQp7Zx1Lm"
    assert rules(scan_text(line, ".env", ".env")) == ["hardcoded-secret"]
    assert scan_text(line, "x.py", ".py") == []
    yml = scan_text("password: Hunter2Hunter2!", "c.yml", ".yml")
    assert rules(yml) == ["hardcoded-password"]


def test_high_entropy_string_low_severity():
    blob = "kJ8s2LqPz0Vn4RtYw7XbC1mDfG6hAeUi3"  # mixed-case base64-ish
    f = scan_text(f'x = "{blob}"', "a.py", ".py")
    assert rules(f) == ["high-entropy-string"] and f[0].severity is Severity.LOW


@pytest.mark.parametrize(
    "line",
    [
        'integrity = "sha512-kJ8s2LqPz0Vn4RtYw7XbC1mDfG6hAeUi3AAAA"',
        'checksum = "kJ8s2LqPz0Vn4RtYw7XbC1mDfG6hAeUi3AAAA"',
        'uuid = "550e8400-e29b-41d4-a716-446655440000"',
        'name = "this_is_a_long_but_plain_identifier_name"',
    ],
)
def test_entropy_rule_false_positive_guards(line):
    assert scan_text(line, "a.py", ".py") == []


def test_docs_only_get_provider_rules():
    assert scan_text('password = "Sup3rS3cretPassw0rd!"', "README.md", ".md") == []
    assert rules(scan_text(f"token: {GH}", "README.md", ".md")) == ["github-token"]


def test_provider_hit_suppresses_generic_duplicate_on_same_line():
    found = scan_text(f'github_token = "{GH}"', "a.py", ".py")
    assert rules(found) == ["github-token"]


def test_long_lines_skipped_and_hostile_input_is_fast():
    minified = f'a="{GH}";' + "x" * 5000
    assert scan_text(minified, "bundle.js", ".js") == []
    hostile = "\n".join([
        "password" * 120,                     # many keyword hits, no value
        "token=" * 150,
        "a" * 999,
        ("pass" + "=" + "'" * 5) * 150,
        ("secret:" + " " * 3) * 140,
    ] * 200)
    start = time.perf_counter()
    scan_text(hostile, "evil.txt", ".cfg")
    assert time.perf_counter() - start < 5


def test_entropy_and_helpers():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2.0
    assert is_placeholder("changeme") and is_placeholder("aaaaaaaa") and not is_placeholder("k8Jd93hFs02n")
    assert redact("abcdefghijkl") == "abcd********" and redact("abc") == "ab******"


def test_per_file_cap():
    text = "\n".join(f'password = "Sup3rS3cretPassw0rd{i}!"' for i in range(200))
    assert len(scan_text(text, "a.py", ".py")) == 50


def test_analyzer_scans_repo_and_skips_noise(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(f'token = "{GH}"\n')
    (tmp_path / ".env").write_text("DB_PASSWORD=Sup3rS3cretPassw0rd!\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text(f'token = "{GH}"\n')
    (tmp_path / "package-lock.json").write_text('{"integrity": "sha512-kJ8s2LqPz0Vn4RtYw7XbC1mDfG6hAeUi3AAAAbbbCCC"}')
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + GH.encode())
    (tmp_path / "big.txt").write_text("x" * 5000)
    settings = Settings(max_file_bytes=4000)
    ctx = AnalysisContext(root=tmp_path, languages=detect_languages(tmp_path), settings=settings)
    out = SecretsAnalyzer().analyze(ctx)
    assert sorted((f.file, f.rule_id) for f in out.findings) == [
        (".env", "hardcoded-password"), ("src/app.py", "github-token"),
    ]
    assert out.message and "skipped" in out.message


def test_private_key_header_stays_readable_but_nothing_else_is_stored():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7Xq1c0ZsecretKEYmaterialLINE\n-----END RSA PRIVATE KEY-----\n"
    found = scan_text(text, "certs/server.key", ".key")
    assert [f.rule_id for f in found] == ["private-key"]          # key body lines are not separate findings
    f = found[0]
    assert f.code_snippet == "-----BEGIN RSA PRIVATE KEY-----"    # header is public, shown as-is
    assert "MIIEow" not in f.code_snippet + f.description
    assert "not stored" in f.description and f.line == 1


def test_redact_text_leaves_pem_header_alone():
    from app.core.secret_patterns import redact_text
    assert redact_text("-----BEGIN PRIVATE KEY-----") == "-----BEGIN PRIVATE KEY-----"

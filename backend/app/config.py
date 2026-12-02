"""Central, environment-driven configuration.

Every value can be overridden with an ``SECSCAN_`` prefixed environment variable,
e.g. ``SECSCAN_CLONE_TIMEOUT_SECONDS=60``. List values are JSON encoded.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECSCAN_", env_file=".env", extra="ignore")

    app_name: str = "SecScan"
    database_url: str = "sqlite:///./data/secscan.db"

    # --- Cloning limits (security requirement: size + time caps) ---
    work_dir: str | None = None  # parent for temp clones; None = system temp dir
    git_binary: str = "git"
    clone_timeout_seconds: int = Field(default=120, ge=1)
    clone_max_bytes: int = Field(default=200 * 1024 * 1024, ge=1)  # 200 MB

    # --- Analysis limits ---
    analyzer_timeout_seconds: int = Field(default=300, ge=1)  # per analyzer subprocess
    max_files: int = Field(default=20_000, ge=1)  # source files considered per scan
    max_file_bytes: int = Field(default=1_000_000, ge=1)  # larger files are skipped by the secrets detector
    max_concurrent_scans: int = Field(default=2, ge=1)
    max_queued_scans: int = Field(default=20, ge=1)  # reject new scans (HTTP 503) beyond this many unfinished ones

    # --- Analyzers ---
    semgrep_configs: list[str] = ["p/security-audit", "p/owasp-top-ten"]
    semgrep_binary: str = "semgrep"
    bandit_binary: str = "bandit"
    osv_enabled: bool = True
    osv_batch_url: str = "https://api.osv.dev/v1/querybatch"
    osv_vuln_url: str = "https://api.osv.dev/v1/vulns/{id}"
    osv_timeout_seconds: int = Field(default=20, ge=1)

    # --- Scan policy (server-side only; never read from the scanned repository) ---
    policy_min_severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "LOW"
    policy_min_confidence: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    policy_rule_allow: list[str] = []   # fnmatch patterns over "tool:rule_id"; empty = allow all
    policy_rule_deny: list[str] = []    # e.g. ["bandit:B101", "secrets:high-entropy-string"]
    bandit_ignore_nosec: bool = True    # audit view: '# nosec' comments do not hide findings

    # --- Authentication ---
    auth_mode: Literal["off", "on"] = "off"   # "off": open API, but triage is refused. "on": login required.
    session_hours: int = Field(default=12, ge=1)
    login_max_failures: int = Field(default=5, ge=1)               # then the account is locked for login_lockout_minutes
    login_lockout_minutes: int = Field(default=5, ge=1)
    rate_limit_login: str = "10/minute"
    cookie_secure: bool | None = None         # None = auto (Secure when the request arrived over HTTPS)
    triage_default_expiry_days: int = Field(default=90, ge=1)      # accepted-risk decisions expire (and reopen) unless set otherwise

    # --- API ---
    rate_limit_scan: str = "5/minute"  # POST /api/scans
    rate_limit_export: str = "30/minute"  # PDF/CSV/JSON report downloads
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    frontend_dist: str | None = None  # built React app served by FastAPI when set


@lru_cache
def get_settings() -> Settings:
    return Settings()

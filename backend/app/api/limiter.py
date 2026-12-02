"""Shared rate limiter (slowapi). Limits are read lazily so they follow the settings."""
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import get_settings

limiter = Limiter(key_func=get_remote_address)


def scan_limit() -> str:
    return get_settings().rate_limit_scan


def login_limit() -> str:
    return get_settings().rate_limit_login


def export_limit() -> str:
    return get_settings().rate_limit_export

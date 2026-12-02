"""FastAPI dependencies: who is calling, and are they allowed?

Auth modes (``SECSCAN_AUTH_MODE``)
* ``off`` - no accounts. Reading and scanning stay open (development / trusted networks) but the
  caller is *anonymous*, and anonymous callers can never triage findings.
* ``on``  - every ``/api`` call except health and login needs a session cookie or a bearer token.

Cookie sessions are HttpOnly + SameSite=Strict, and state-changing requests made with a cookie must
carry ``X-Requested-With: SecScan`` (a header a cross-site form cannot set). Bearer tokens are not
ambient credentials, so they are exempt from that check.
"""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.auth import service
from app.db.models import ROLE_RANK
from app.db.session import get_db

COOKIE_NAME = "secscan_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "SecScan"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    authenticated: bool
    via: str            # "session" | "token" | "anonymous"
    user_id: int | None


ANONYMOUS = Principal("anonymous", "analyst", False, "anonymous", None)


def _unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def resolve_principal(request: Request, db: Session) -> Principal | None:
    """The caller's identity, or None if not authenticated. Raises 403 on a CSRF violation."""
    settings = request.app.state.settings
    if settings.auth_mode == "off":
        return ANONYMOUS

    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        user = service.lookup_api_token(db, header[7:].strip())
        return Principal(user.username, user.role, True, "token", user.id) if user else None

    cookie = request.cookies.get(COOKIE_NAME)
    if cookie:
        user = service.lookup_session(db, cookie)
        if user is None:
            return None
        if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            raise HTTPException(status_code=403, detail="Missing CSRF header.")
        return Principal(user.username, user.role, True, "session", user.id)
    return None


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    principal = resolve_principal(request, db)
    if principal is None:
        raise _unauthorized()
    return principal


def get_principal_optional(request: Request, db: Session = Depends(get_db)) -> Principal | None:
    try:
        return resolve_principal(request, db)
    except HTTPException:
        return None


def require_role(minimum: str):
    """Dependency factory: caller must have at least ``minimum`` (anonymous counts as analyst in off mode)."""
    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if ROLE_RANK[principal.role] < ROLE_RANK[minimum]:
            raise HTTPException(status_code=403, detail=f"This action needs the '{minimum}' role.")
        return principal
    return dependency


def require_authenticated(minimum: str):
    """Like ``require_role`` but anonymous callers are refused even when auth is off (used for triage)."""
    def dependency(principal: Principal = Depends(require_role(minimum))) -> Principal:
        if not principal.authenticated:
            raise HTTPException(
                status_code=403,
                detail="Triage needs authentication. Set SECSCAN_AUTH_MODE=on, create a user and sign in.",
            )
        return principal
    return dependency

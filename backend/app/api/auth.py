"""Login, logout, current user and API tokens."""
from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.limiter import limiter, login_limit
from app.auth import service
from app.auth.deps import (
    COOKIE_NAME, CSRF_HEADER, CSRF_VALUE, Principal, get_principal, get_principal_optional,
)
from app.db.models import User, utcnow
from app.db.session import get_db

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=300)


class UserOut(BaseModel):
    username: str
    role: str


class MeOut(BaseModel):
    auth_mode: str
    user: UserOut | None = None


class TokenIn(BaseModel):
    name: str = Field(..., max_length=80, examples=["ci-pipeline"])
    expires_in_days: int | None = Field(None, ge=1, le=365, description="Optional expiration in days.")


class TokenOut(BaseModel):
    id: int
    name: str
    created_at: datetime
    last_used_at: datetime | None = None
    expires_at: datetime | None = None


class TokenCreated(TokenOut):
    token: str = Field(description="Shown once. Send it as 'Authorization: Bearer <token>'.")


def _cookie_secure(request: Request) -> bool:
    configured = request.app.state.settings.cookie_secure
    return configured if configured is not None else request.url.scheme == "https"


@router.get("/me", response_model=MeOut, summary="Current user (or none) and the server's auth mode")
def me(request: Request, principal: Principal | None = Depends(get_principal_optional)) -> MeOut:
    mode = request.app.state.settings.auth_mode
    if principal is None or not principal.authenticated:
        return MeOut(auth_mode=mode)
    return MeOut(auth_mode=mode, user=UserOut(username=principal.username, role=principal.role))


@router.post("/login", response_model=MeOut, summary="Sign in (sets an HttpOnly session cookie)")
@limiter.limit(login_limit)
def login(request: Request, response: Response, body: LoginIn, db: Session = Depends(get_db)) -> MeOut:
    settings = request.app.state.settings
    if settings.auth_mode == "off":
        raise HTTPException(status_code=400, detail="Authentication is disabled on this server.")
    if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(status_code=403, detail="Missing CSRF header.")

    user = service.authenticate(db, body.username, body.password, settings)
    if user is None:  # one message for unknown user / wrong password / locked / disabled
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    old_cookie = request.cookies.get(COOKIE_NAME)
    if old_cookie:
        service.delete_session(db, old_cookie)
    raw = service.create_session(db, user, settings.session_hours)
    response.set_cookie(
        COOKIE_NAME, raw, max_age=settings.session_hours * 3600, httponly=True, samesite="strict",
        secure=_cookie_secure(request), path="/",
    )
    return MeOut(auth_mode=settings.auth_mode, user=UserOut(username=user.username, role=user.role))


@router.post("/logout", status_code=204, summary="Sign out")
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           _: Principal = Depends(get_principal)) -> None:
    raw = request.cookies.get(COOKIE_NAME)
    if raw:
        service.delete_session(db, raw)
    response.delete_cookie(
        COOKIE_NAME, path="/", httponly=True, samesite="strict", secure=_cookie_secure(request),
    )


# ------------------------------------------------------------------ API tokens (session-only management)
def _session_user(principal: Principal, db: Session) -> User:
    if principal.via != "session" or principal.user_id is None:
        raise HTTPException(status_code=403, detail="Manage API tokens from a signed-in browser session.")
    user = db.get(User, principal.user_id)
    if user is None:  # pragma: no cover - the session lookup just resolved this user
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


@router.get("/tokens", response_model=list[TokenOut], summary="Your active API tokens")
def list_tokens(db: Session = Depends(get_db), principal: Principal = Depends(get_principal)):
    return service.list_api_tokens(db, _session_user(principal, db))


@router.post("/tokens", response_model=TokenCreated, status_code=201, summary="Create an API token")
@limiter.limit(login_limit)
def create_token(request: Request, body: TokenIn, db: Session = Depends(get_db),
                 principal: Principal = Depends(get_principal)):
    user = _session_user(principal, db)
    expires_at = utcnow() + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    try:
        token, raw = service.create_api_token(db, user, body.name, expires_at=expires_at)
    except service.AuthError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return TokenCreated(id=token.id, name=token.name, created_at=token.created_at,
                        last_used_at=token.last_used_at, expires_at=token.expires_at, token=raw)


@router.delete("/tokens/{token_id}", status_code=204, summary="Revoke an API token")
def revoke_token(token_id: int, db: Session = Depends(get_db), principal: Principal = Depends(get_principal)) -> None:
    if not service.revoke_api_token(db, _session_user(principal, db), token_id):
        raise HTTPException(status_code=404, detail="Token not found.")

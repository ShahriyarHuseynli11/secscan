"""Users, sessions and API tokens. No web-framework code lives here (see ``auth/deps.py``)."""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
from datetime import datetime, timedelta

from sqlalchemy import case, delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.auth.passwords import DUMMY_HASH, hash_password, validate_new_password, verify_password
from app.config import Settings
from app.db.models import ROLE_RANK, ApiToken, User, UserSession, utcnow

log = logging.getLogger("secscan.auth")

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
TOKEN_PREFIX = "sst_"
TOKEN_TOUCH_INTERVAL = timedelta(minutes=5)  # don't write to the DB on every API call
MAX_ACTIVE_TOKENS_PER_USER = 50


class AuthError(ValueError):
    """Bad input to a user-management operation (safe to show to the operator)."""


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def normalize_username(username: str) -> str:
    return username.strip().lower()


def _check_password(password: str) -> None:
    try:
        validate_new_password(password)
    except ValueError as exc:  # surface policy failures as AuthError so callers show a message, not a traceback
        raise AuthError(str(exc)) from None


# ------------------------------------------------------------------ user management
def create_user(db: Session, username: str, password: str, role: str = "viewer") -> User:
    username = normalize_username(username)
    if not USERNAME_RE.match(username):
        raise AuthError("Username must be 3-32 characters: lowercase letters, digits, '.', '_' or '-'.")
    if role not in ROLE_RANK:
        raise AuthError(f"Role must be one of: {', '.join(ROLE_RANK)}.")
    _check_password(password)
    if db.scalar(select(User).where(User.username == username)):
        raise AuthError(f"User '{username}' already exists.")
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    db.commit()
    return user


def get_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == normalize_username(username)))


def _require_user(db: Session, username: str) -> User:
    user = get_user(db, username)
    if user is None:
        raise AuthError(f"No such user '{username}'.")
    return user


def _revoke_sessions(db: Session, user_id: int) -> None:
    db.execute(delete(UserSession).where(UserSession.user_id == user_id))


def _revoke_api_tokens(db: Session, user_id: int, now: datetime | None = None) -> int:
    now = now or utcnow()
    result = db.execute(
        update(ApiToken).where(
            ApiToken.user_id == user_id,
            ApiToken.revoked_at.is_(None),
            or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now),
        ).values(revoked_at=now)
    )
    return result.rowcount or 0


def revoke_sessions(db: Session, user: User) -> None:
    _revoke_sessions(db, user.id)
    db.commit()


def revoke_user_tokens(db: Session, username: str) -> int:
    user = _require_user(db, username)
    count = _revoke_api_tokens(db, user.id)
    db.commit()
    return count


def list_user_tokens(db: Session, username: str) -> list[ApiToken]:
    return list_api_tokens(db, _require_user(db, username))


def set_password(db: Session, username: str, password: str) -> None:
    _check_password(password)
    user = _require_user(db, username)
    user.password_hash = hash_password(password)
    user.failed_logins, user.locked_until = 0, None
    _revoke_sessions(db, user.id)     # a changed password logs everyone out
    _revoke_api_tokens(db, user.id)   # ...and invalidates existing API tokens in the same transaction
    db.commit()


def set_role(db: Session, username: str, role: str) -> None:
    if role not in ROLE_RANK:
        raise AuthError(f"Role must be one of: {', '.join(ROLE_RANK)}.")
    user = _require_user(db, username)
    user.role = role
    db.commit()


def set_disabled(db: Session, username: str, disabled: bool) -> None:
    user = _require_user(db, username)
    user.disabled = disabled
    if disabled:
        _revoke_sessions(db, user.id)
        _revoke_api_tokens(db, user.id)  # prevent old tokens reactivating if re-enabled later
    db.commit()


def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username)).all())


# ------------------------------------------------------------------ login
def authenticate(db: Session, username: str, password: str, settings: Settings, now: datetime | None = None) -> User | None:
    """Verify credentials with lockout. Returns the user, or None (callers must not say which part failed)."""
    now = now or utcnow()
    user = get_user(db, username)
    if user is None:
        verify_password(password, DUMMY_HASH)           # equalise timing with the "wrong password" path
        log.warning("login failed: unknown user")
        return None

    locked = user.locked_until is not None and user.locked_until > now
    if locked or user.disabled:
        verify_password(password, DUMMY_HASH)           # no password check while locked: don't help brute force
        log.warning("login refused for %s (%s)", user.username, "disabled" if user.disabled else "locked")
        return None

    if not verify_password(password, user.password_hash):
        lock_until = now + timedelta(minutes=settings.login_lockout_minutes)
        next_fails = User.failed_logins + 1
        db.execute(
            update(User).where(User.id == user.id).values(
                failed_logins=case((next_fails >= settings.login_max_failures, 0), else_=next_fails),
                locked_until=case((next_fails >= settings.login_max_failures, lock_until), else_=User.locked_until),
            )
        )
        db.commit()
        db.refresh(user)
        if user.locked_until is not None and user.locked_until >= lock_until:
            log.warning("account %s locked for %d min after repeated failures", user.username, settings.login_lockout_minutes)
        log.warning("login failed for %s", user.username)
        return None

    db.execute(update(User).where(User.id == user.id).values(failed_logins=0, locked_until=None))
    db.commit()
    db.refresh(user)
    log.info("login ok for %s", user.username)
    return user


# ------------------------------------------------------------------ sessions
def create_session(db: Session, user: User, hours: int, now: datetime | None = None) -> str:
    now = now or utcnow()
    db.execute(delete(UserSession).where(UserSession.expires_at < now))  # opportunistic clean-up
    raw = secrets.token_urlsafe(32)
    db.add(UserSession(token_hash=_sha256(raw), user_id=user.id, created_at=now, expires_at=now + timedelta(hours=hours)))
    db.commit()
    return raw


def lookup_session(db: Session, raw: str, now: datetime | None = None) -> User | None:
    now = now or utcnow()
    sess = db.get(UserSession, _sha256(raw))
    if sess is None or sess.expires_at <= now:
        return None
    user = db.get(User, sess.user_id)
    return user if user is not None and not user.disabled else None


def delete_session(db: Session, raw: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == _sha256(raw)))
    db.commit()


# ------------------------------------------------------------------ API tokens
def create_api_token(db: Session, user: User, name: str, expires_at: datetime | None = None) -> tuple[ApiToken, str]:
    name = name.strip()
    if not 1 <= len(name) <= 80:
        raise AuthError("Token name must be 1-80 characters.")
    now = utcnow()
    active_count = db.scalar(
        select(func.count(ApiToken.id)).where(
            ApiToken.user_id == user.id,
            ApiToken.revoked_at.is_(None),
            or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now),
        )
    ) or 0
    if active_count >= MAX_ACTIVE_TOKENS_PER_USER:
        raise AuthError(f"You already have {MAX_ACTIVE_TOKENS_PER_USER} active API tokens. Revoke an unused token first.")
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    token = ApiToken(user_id=user.id, name=name, token_hash=_sha256(raw), expires_at=expires_at)
    db.add(token)
    db.commit()
    return token, raw  # the raw value is shown once and never stored


def lookup_api_token(db: Session, raw: str, now: datetime | None = None) -> User | None:
    now = now or utcnow()
    token = db.scalar(select(ApiToken).where(ApiToken.token_hash == _sha256(raw)))
    if token is None or token.revoked_at is not None:
        return None
    if token.expires_at is not None and token.expires_at <= now:
        return None
    user = db.get(User, token.user_id)
    if user is None or user.disabled:
        return None
    if token.last_used_at is None or now - token.last_used_at > TOKEN_TOUCH_INTERVAL:
        token.last_used_at = now
        db.commit()
    return user


def list_api_tokens(db: Session, user: User, now: datetime | None = None) -> list[ApiToken]:
    now = now or utcnow()
    return list(db.scalars(
        select(ApiToken).where(
            ApiToken.user_id == user.id,
            ApiToken.revoked_at.is_(None),
            or_(ApiToken.expires_at.is_(None), ApiToken.expires_at > now),
        ).order_by(ApiToken.id)
    ).all())


def revoke_api_token(db: Session, user: User, token_id: int) -> bool:
    token = db.get(ApiToken, token_id)
    if token is None or token.user_id != user.id or token.revoked_at is not None:
        return False
    token.revoked_at = utcnow()
    db.commit()
    return True

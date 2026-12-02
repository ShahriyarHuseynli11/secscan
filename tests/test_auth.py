from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.limiter import limiter
from app.auth import service
from app.auth.passwords import DUMMY_HASH, MAX_PASSWORD_LENGTH, hash_password, validate_new_password, verify_password
from app.config import Settings, get_settings
from app.db.models import ApiToken, UserSession, utcnow
from app.db.session import get_sessionmaker, session_scope
from app.main import create_app
from tests.conftest import CSRF, PASSWORDS, api_settings, login

URL = "https://github.com/OWASP/NodeGoat"


# ------------------------------------------------------------------ passwords
def test_hash_and_verify():
    h = hash_password("correct horse battery")
    assert h.startswith("scrypt$") and "correct" not in h
    assert verify_password("correct horse battery", h)
    assert not verify_password("correct horse batterY", h) and not verify_password("", h)


def test_hashes_are_salted():
    assert hash_password("same-password-1") != hash_password("same-password-1")


@pytest.mark.parametrize("stored", ["", "plaintext", "scrypt$1$2", "bcrypt$a$b$c$d$e", "scrypt$x$y$z$!!$??", "scrypt$16384$8$1$AAAA$AAAA"])
def test_malformed_stored_hashes_fail_closed(stored):
    assert verify_password("anything-at-all", stored) is False


def test_password_rules_and_work_bound():
    for bad in ("short", "x" * 11, "x" * (MAX_PASSWORD_LENGTH + 1)):
        with pytest.raises(ValueError):
            validate_new_password(bad)
    validate_new_password("x" * 12)
    assert verify_password("x" * (MAX_PASSWORD_LENGTH + 1), hash_password("y" * 12)) is False   # no huge-input DoS
    assert DUMMY_HASH.startswith("scrypt$")


# ------------------------------------------------------------------ service
@pytest.fixture
def db(mem_db):
    session = get_sessionmaker()()
    yield session
    session.close()


def settings(**kw):
    return Settings(database_url="sqlite:///:memory:", login_max_failures=3, login_lockout_minutes=5, **kw)


def test_create_user_validation(db):
    u = service.create_user(db, "  Alice ", "alice-password-1", "analyst")
    assert u.username == "alice" and u.role == "analyst" and "alice-password" not in u.password_hash
    for args in (("al", "alice-password-1", "viewer"), ("Bad Name", "alice-password-1", "viewer"),
                 ("bob", "short", "viewer"), ("bob", "bob-password-123", "superuser"), ("alice", "alice-password-1", "viewer"),
                 ("-lead", "alice-password-1", "viewer"), ("a" * 33, "alice-password-1", "viewer")):
        with pytest.raises(service.AuthError):
            service.create_user(db, *args)


def test_authenticate_success_and_failures(db):
    service.create_user(db, "alice", "alice-password-1", "viewer")
    assert service.authenticate(db, "ALICE", "alice-password-1", settings()).username == "alice"
    assert service.authenticate(db, "alice", "wrong-password-xx", settings()) is None
    assert service.authenticate(db, "nobody", "whatever-password", settings()) is None      # unknown user: same outcome


def test_lockout_after_repeated_failures_then_unlock(db):
    service.create_user(db, "alice", "alice-password-1", "viewer")
    now = utcnow()
    for _ in range(3):
        assert service.authenticate(db, "alice", "bad-password-123", settings(), now) is None
    # locked: even the right password is refused
    assert service.authenticate(db, "alice", "alice-password-1", settings(), now + timedelta(minutes=1)) is None
    assert service.get_user(db, "alice").locked_until is not None
    # after the lockout window the right password works again and the counters reset
    assert service.authenticate(db, "alice", "alice-password-1", settings(), now + timedelta(minutes=6)) is not None
    u = service.get_user(db, "alice")
    assert u.failed_logins == 0 and u.locked_until is None


def test_failures_below_the_limit_reset_on_success(db):
    service.create_user(db, "alice", "alice-password-1", "viewer")
    for _ in range(2):
        service.authenticate(db, "alice", "bad-password-123", settings())
    assert service.authenticate(db, "alice", "alice-password-1", settings())
    assert service.get_user(db, "alice").failed_logins == 0


def test_disabled_user_cannot_log_in(db):
    service.create_user(db, "alice", "alice-password-1", "viewer")
    service.set_disabled(db, "alice", True)
    assert service.authenticate(db, "alice", "alice-password-1", settings()) is None
    service.set_disabled(db, "alice", False)
    assert service.authenticate(db, "alice", "alice-password-1", settings())


def test_session_lifecycle_and_hashing(db):
    u = service.create_user(db, "alice", "alice-password-1", "viewer")
    raw = service.create_session(db, u, 12)
    stored = db.scalars(select(UserSession)).all()
    assert len(stored) == 1 and raw not in stored[0].token_hash and len(stored[0].token_hash) == 64   # only a hash is stored
    assert service.lookup_session(db, raw).id == u.id
    assert service.lookup_session(db, raw + "x") is None
    assert service.lookup_session(db, raw, now=utcnow() + timedelta(hours=13)) is None                 # expired
    service.delete_session(db, raw)
    assert service.lookup_session(db, raw) is None


def test_expired_sessions_are_purged_on_next_login(db):
    u = service.create_user(db, "alice", "alice-password-1", "viewer")
    old = service.create_session(db, u, 1, now=utcnow() - timedelta(hours=5))
    service.create_session(db, u, 1)
    hashes = {s.token_hash for s in db.scalars(select(UserSession)).all()}
    assert service._sha256(old) not in hashes and len(hashes) == 1


def test_password_change_and_disable_revoke_sessions(db):
    u = service.create_user(db, "alice", "alice-password-1", "viewer")
    raw = service.create_session(db, u, 12)
    service.set_password(db, "alice", "new-password-1234")
    assert service.lookup_session(db, raw) is None
    assert service.authenticate(db, "alice", "new-password-1234", settings())
    raw2 = service.create_session(db, u, 12)
    service.set_disabled(db, "alice", True)
    assert service.lookup_session(db, raw2) is None


def test_set_password_clears_a_lockout(db):
    service.create_user(db, "alice", "alice-password-1", "viewer")
    for _ in range(3):
        service.authenticate(db, "alice", "bad-password-123", settings())
    service.set_password(db, "alice", "fresh-password-123")
    assert service.authenticate(db, "alice", "fresh-password-123", settings())


def test_api_token_lifecycle(db):
    u = service.create_user(db, "alice", "alice-password-1", "analyst")
    token, raw = service.create_api_token(db, u, " ci ")
    assert raw.startswith("sst_") and token.name == "ci"
    assert raw not in db.scalars(select(ApiToken)).one().token_hash
    assert service.lookup_api_token(db, raw).id == u.id
    assert db.scalars(select(ApiToken)).one().last_used_at is not None
    assert service.lookup_api_token(db, raw + "x") is None
    other = service.create_user(db, "mallory", "mallory-password-1", "viewer")
    assert service.revoke_api_token(db, other, token.id) is False       # not yours
    assert service.revoke_api_token(db, u, token.id) is True
    assert service.lookup_api_token(db, raw) is None and service.list_api_tokens(db, u) == []
    for bad in ("", "x" * 81):
        with pytest.raises(service.AuthError):
            service.create_api_token(db, u, bad)


def test_disabled_users_tokens_stop_working(db):
    u = service.create_user(db, "alice", "alice-password-1", "analyst")
    _, raw = service.create_api_token(db, u, "ci")
    service.set_disabled(db, "alice", True)
    assert service.lookup_api_token(db, raw) is None


# ------------------------------------------------------------------ HTTP: anonymous access
@pytest.mark.parametrize("method,path", [
    ("get", "/api/scans"), ("get", "/api/scans/1"), ("get", "/api/scans/1/findings"), ("get", "/api/scans/1/summary"),
    ("get", "/api/repositories"), ("get", "/api/policy"), ("get", "/api/compare?base=1&target=2"),
    ("get", "/api/scans/1/report.json"), ("post", "/api/scans"), ("get", "/api/auth/tokens"),
    ("post", "/api/auth/logout"),
])
def test_everything_requires_authentication_when_auth_is_on(auth_idle, method, path):
    r = getattr(auth_idle, method)(path, **({"json": {"url": URL}} if method == "post" and path == "/api/scans" else {}))
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_open_endpoints_stay_open(auth_idle):
    assert auth_idle.get("/api/health").status_code == 200
    assert auth_idle.get("/docs").status_code == 200
    me = auth_idle.get("/api/auth/me").json()
    assert me == {"auth_mode": "on", "user": None}


# ------------------------------------------------------------------ HTTP: login / logout / cookie
def test_login_sets_a_hardened_cookie_and_me_reflects_it(auth_idle):
    r = login(auth_idle, "analyst")
    assert r.status_code == 200 and r.json()["user"] == {"username": "analyst", "role": "analyst"}
    cookie = r.headers["set-cookie"].lower()
    assert "secscan_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie
    assert "secure" not in cookie                                         # plain-HTTP test client: not marked Secure
    assert "password" not in r.text
    assert auth_idle.get("/api/auth/me").json()["user"]["username"] == "analyst"
    assert auth_idle.get("/api/scans").status_code == 200


def test_cookie_is_marked_secure_over_https_and_when_forced():
    app = create_app(api_settings(auth_mode="on"))
    with TestClient(app, base_url="https://testserver") as c:
        from tests.conftest import make_users
        make_users()
        assert "secure" in login(c, "viewer").headers["set-cookie"].lower()
    with TestClient(create_app(api_settings(auth_mode="on", cookie_secure=True))) as c:
        make_users()
        assert "secure" in login(c, "viewer").headers["set-cookie"].lower()


def test_login_failures_are_indistinguishable(auth_idle):
    wrong = login(auth_idle, "analyst", "wrong-password-123")
    unknown = login(auth_idle, "nobody", "wrong-password-123")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid username or password."}
    assert "set-cookie" not in wrong.headers


def test_lockout_over_http(auth_idle):
    for _ in range(3):
        assert login(auth_idle, "analyst", "bad-password-123").status_code == 401
    r = login(auth_idle, "analyst")                                        # correct password, but locked
    assert r.status_code == 401 and r.json() == {"detail": "Invalid username or password."}
    assert login(auth_idle, "viewer").status_code == 200                   # other accounts unaffected


def test_login_needs_csrf_header_and_bounded_input(auth_idle):
    body = {"username": "viewer", "password": PASSWORDS["viewer"]}
    assert auth_idle.post("/api/auth/login", json=body).status_code == 403          # no X-Requested-With
    assert auth_idle.post("/api/auth/login", json={"username": "x" * 65, "password": "p"}, headers=CSRF).status_code == 422
    assert auth_idle.post("/api/auth/login", json={"username": "a", "password": "p" * 301}, headers=CSRF).status_code == 422
    assert auth_idle.post("/api/auth/login", json={}, headers=CSRF).status_code == 422


def test_logout_invalidates_the_session_server_side(auth_idle):
    login(auth_idle, "viewer")
    stolen = auth_idle.cookies.get("secscan_session")
    assert auth_idle.post("/api/auth/logout", headers=CSRF).status_code == 204
    assert auth_idle.get("/api/scans").status_code == 401
    other = TestClient(auth_idle.app)                                      # replay the old cookie from elsewhere
    other.cookies.set("secscan_session", stolen)
    assert other.get("/api/scans").status_code == 401


def test_expired_session_is_rejected(auth_idle):
    login(auth_idle, "viewer")
    with session_scope() as db:
        for s in db.scalars(select(UserSession)).all():
            s.expires_at = utcnow() - timedelta(seconds=1)
    assert auth_idle.get("/api/scans").status_code == 401


def test_disabled_account_is_cut_off_immediately(auth_idle):
    login(auth_idle, "viewer")
    with session_scope() as db:
        service.set_disabled(db, "viewer", True)
    assert auth_idle.get("/api/scans").status_code == 401


def test_garbage_credentials_are_rejected(auth_idle):
    auth_idle.cookies.set("secscan_session", "not-a-real-token")
    assert auth_idle.get("/api/scans").status_code == 401
    auth_idle.cookies.clear()
    for bad in ("Bearer ", "Bearer nope", "Basic abc", "bearer sst_" + "x" * 43):
        assert auth_idle.get("/api/scans", headers={"Authorization": bad}).status_code == 401


def test_login_is_rate_limited(monkeypatch, auth_idle):
    monkeypatch.setenv("SECSCAN_RATE_LIMIT_LOGIN", "4/minute")
    get_settings.cache_clear()
    limiter.reset()
    codes = [login(auth_idle, "viewer", "bad-password-123").status_code for _ in range(6)]
    assert codes[:2] == [401, 401] and codes[-1] == 429


# ------------------------------------------------------------------ HTTP: roles + CSRF
def test_role_matrix(auth_idle):
    scan = {"json": {"url": URL}, "headers": CSRF}
    login(auth_idle, "viewer")
    assert auth_idle.get("/api/scans").status_code == 200                              # viewers read
    assert auth_idle.post("/api/scans", **scan).status_code == 403                     # ...but can't scan
    assert "analyst" in auth_idle.post("/api/scans", **scan).json()["detail"]
    login(auth_idle, "analyst")
    assert auth_idle.post("/api/scans", **scan).status_code == 202
    login(auth_idle, "admin")
    assert auth_idle.post("/api/scans", json={"url": "https://github.com/a/other"}, headers=CSRF).status_code == 202


def test_cookie_requests_need_the_csrf_header(auth_idle):
    login(auth_idle, "analyst")
    r = auth_idle.post("/api/scans", json={"url": URL})                                # no header: a cross-site form
    assert r.status_code == 403 and r.json() == {"detail": "Missing CSRF header."}
    assert auth_idle.post("/api/scans", json={"url": URL}, headers={"X-Requested-With": "other"}).status_code == 403
    assert auth_idle.post("/api/scans", json={"url": URL}, headers=CSRF).status_code == 202
    assert auth_idle.get("/api/scans").status_code == 200                              # reads never need it
    assert auth_idle.calls == [(1, auth_idle.calls[0][1])]                             # the blocked ones started nothing


# ------------------------------------------------------------------ HTTP: API tokens
def test_token_flow(auth_idle):
    login(auth_idle, "analyst")
    created = auth_idle.post("/api/auth/tokens", json={"name": "ci"}, headers=CSRF)
    assert created.status_code == 201
    raw, tid = created.json()["token"], created.json()["id"]
    assert raw.startswith("sst_")
    listed = auth_idle.get("/api/auth/tokens").json()
    assert [t["name"] for t in listed] == ["ci"] and raw not in str(listed)             # never shown again

    script = TestClient(auth_idle.app)                                                  # a different client: no cookie
    bearer = {"Authorization": f"Bearer {raw}"}
    assert script.get("/api/scans", headers=bearer).status_code == 200
    assert script.post("/api/scans", json={"url": URL}, headers=bearer).status_code == 202   # no CSRF header needed
    assert script.get("/api/auth/me", headers=bearer).json()["user"] == {"username": "analyst", "role": "analyst"}
    # a token can't mint or manage tokens
    assert script.post("/api/auth/tokens", json={"name": "x"}, headers=bearer).status_code == 403
    assert script.get("/api/auth/tokens", headers=bearer).status_code == 403

    assert auth_idle.delete(f"/api/auth/tokens/{tid}", headers=CSRF).status_code == 204
    assert script.get("/api/scans", headers=bearer).status_code == 401
    assert auth_idle.delete(f"/api/auth/tokens/{tid}", headers=CSRF).status_code == 404


def test_token_inherits_the_users_role(auth_idle):
    login(auth_idle, "viewer")
    raw = auth_idle.post("/api/auth/tokens", json={"name": "ro"}, headers=CSRF).json()["token"]
    script = TestClient(auth_idle.app)
    assert script.post("/api/scans", json={"url": URL}, headers={"Authorization": f"Bearer {raw}"}).status_code == 403


def test_token_validation_and_ownership(auth_idle):
    login(auth_idle, "analyst")
    assert auth_idle.post("/api/auth/tokens", json={"name": ""}, headers=CSRF).status_code == 422
    assert auth_idle.post("/api/auth/tokens", json={"name": "x" * 81}, headers=CSRF).status_code == 422
    tid = auth_idle.post("/api/auth/tokens", json={"name": "mine"}, headers=CSRF).json()["id"]
    login(auth_idle, "viewer")
    assert auth_idle.delete(f"/api/auth/tokens/{tid}", headers=CSRF).status_code == 404   # can't revoke someone else's
    assert auth_idle.get("/api/auth/tokens").json() == []


def test_token_creation_needs_csrf_header(auth_idle):
    login(auth_idle, "analyst")
    assert auth_idle.post("/api/auth/tokens", json={"name": "ci"}).status_code == 403


# ------------------------------------------------------------------ auth off / CORS
def test_auth_off_mode(idle_client):
    assert idle_client.get("/api/auth/me").json() == {"auth_mode": "off", "user": None}
    r = idle_client.post("/api/auth/login", json={"username": "a", "password": "b"}, headers=CSRF)
    assert r.status_code == 400 and "disabled" in r.json()["detail"]
    assert idle_client.get("/api/scans").status_code == 200                              # open, as before
    assert idle_client.post("/api/scans", json={"url": URL}).status_code == 202


def test_cors_allows_credentials_and_the_csrf_header_for_configured_origins(auth_idle):
    r = auth_idle.options("/api/scans", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST",
                                                 "Access-Control-Request-Headers": "x-requested-with,content-type"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert r.headers["access-control-allow-credentials"] == "true"
    assert "x-requested-with" in r.headers["access-control-allow-headers"].lower()
    bad = auth_idle.options("/api/scans", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers


# ------------------------------------------------------------------ CLI
@pytest.fixture
def cli(monkeypatch, tmp_path):
    import io
    import sys
    from app import manage
    monkeypatch.setenv("SECSCAN_DATABASE_URL", f"sqlite:///{tmp_path}/cli.db")
    get_settings.cache_clear()

    def run(*argv, stdin=""):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        return manage.main(list(argv))
    return run


def test_cli_user_management(cli, capsys):
    assert cli("create-user", "--username", "alice", "--role", "analyst", "--password-stdin", stdin="alice-password-1\n") == 0
    assert "created analyst 'alice'" in capsys.readouterr().out
    assert cli("create-user", "--username", "alice", "--password-stdin", stdin="alice-password-1\n") == 1       # duplicate
    assert "already exists" in capsys.readouterr().err
    assert cli("create-user", "--username", "bob", "--password-stdin", stdin="short\n") == 1
    assert "at least 12" in capsys.readouterr().err
    assert cli("set-role", "--username", "alice", "--role", "admin") == 0
    assert cli("disable-user", "--username", "alice") == 0
    assert cli("list-users") == 0 and "(disabled)" in capsys.readouterr().out
    assert cli("enable-user", "--username", "alice") == 0
    assert cli("set-password", "--username", "alice", "--password-stdin", stdin="another-password-1\n") == 0
    assert cli("set-password", "--username", "ghost", "--password-stdin", stdin="another-password-1\n") == 1
    assert "No such user" in capsys.readouterr().err
    with session_scope() as db:
        u = service.get_user(db, "alice")
        assert u.role == "admin" and not u.disabled and verify_password("another-password-1", u.password_hash)


def test_cli_never_takes_a_password_on_the_command_line():
    from app.manage import build_parser
    help_text = build_parser().format_help() + " ".join(
        a.format_help() for sp in build_parser()._subparsers._group_actions for a in sp.choices.values())
    assert "--password " not in help_text and "--password-stdin" in help_text

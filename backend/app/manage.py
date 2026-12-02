"""Operator CLI for user management (there is deliberately no HTTP API for creating users).

    python -m app.manage create-user --username alice --role analyst
    python -m app.manage list-users

Passwords are prompted for (never passed on the command line); use ``--password-stdin`` in scripts.
In Docker:  docker compose exec secscan python -m app.manage create-user --username admin --role admin
"""
from __future__ import annotations

import argparse
import getpass
import sys

from app.auth import service
from app.config import get_settings
from app.db.models import ROLE_RANK
from app.db.session import init_engine, session_scope


def _read_password(from_stdin: bool, confirm: bool = True) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat password: ") != first:
        raise service.AuthError("Passwords do not match.")
    return first


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m app.manage", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user", help="create an account")
    cu.add_argument("--username", required=True)
    cu.add_argument("--role", choices=list(ROLE_RANK), default="viewer")
    cu.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    sp = sub.add_parser("set-password", help="change a password (signs the user out everywhere)")
    sp.add_argument("--username", required=True)
    sp.add_argument("--password-stdin", action="store_true")
    sr = sub.add_parser("set-role", help="change a role")
    sr.add_argument("--username", required=True)
    sr.add_argument("--role", choices=list(ROLE_RANK), required=True)
    for name, text in (("disable-user", "block login and revoke sessions/tokens"), ("enable-user", "re-allow login")):
        d = sub.add_parser(name, help=text)
        d.add_argument("--username", required=True)
    sub.add_parser("list-users", help="show all accounts")
    lt = sub.add_parser("list-tokens", help="show active API tokens for a user")
    lt.add_argument("--username", required=True)
    rt = sub.add_parser("revoke-tokens", help="revoke all active API tokens for a user")
    rt.add_argument("--username", required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    init_engine(get_settings().database_url)
    try:
        with session_scope() as db:
            if args.cmd == "create-user":
                user = service.create_user(db, args.username, _read_password(args.password_stdin), args.role)
                print(f"created {user.role} '{user.username}'")
            elif args.cmd == "set-password":
                service.set_password(db, args.username, _read_password(args.password_stdin))
                print(f"password updated for '{args.username}'; existing sessions and API tokens were revoked")
            elif args.cmd == "set-role":
                service.set_role(db, args.username, args.role)
                print(f"'{args.username}' is now {args.role}")
            elif args.cmd in ("disable-user", "enable-user"):
                service.set_disabled(db, args.username, args.cmd == "disable-user")
                print(f"'{args.username}' {'disabled' if args.cmd == 'disable-user' else 'enabled'}")
            elif args.cmd == "list-users":
                for u in service.list_users(db):
                    flags = " (disabled)" if u.disabled else ""
                    print(f"{u.username:<24} {u.role:<8}{flags}")
            elif args.cmd == "list-tokens":
                tokens = service.list_user_tokens(db, args.username)
                if not tokens:
                    print(f"no active API tokens for '{args.username}'")
                for t in tokens:
                    last = t.last_used_at.strftime("%Y-%m-%d %H:%M UTC") if t.last_used_at else "never"
                    exp = t.expires_at.strftime("%Y-%m-%d") if t.expires_at else "never"
                    print(f"#{t.id:<4} {t.name:<30} last_used={last:<20} expires={exp}")
            elif args.cmd == "revoke-tokens":
                n = service.revoke_user_tokens(db, args.username)
                print(f"revoked {n} API token(s) for '{args.username}'")
    except service.AuthError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

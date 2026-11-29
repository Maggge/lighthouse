"""Command line user management, e.g. to create the first admin.

    uv run lighthouse-admin create-user markus --role admin
    uv run lighthouse-admin create-user max.muster@example.org --entra
    uv run lighthouse-admin set-password markus
    uv run lighthouse-admin list-users
"""

import argparse
import getpass
import sys

from sqlmodel import Session, select

from . import models  # noqa: F401  (registers tables)
from .db import get_engine
from .models import AuthSource, Role, User, utcnow
from .services import auth


def _read_password(args, username: str) -> str:
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Passwort: ")
        if getpass.getpass("Passwort wiederholen: ") != password:
            sys.exit("Die Passwörter stimmen nicht überein.")
    problem = auth.password_problem(password, username)
    if problem:
        sys.exit(problem)
    return password


def create_user(session: Session, args) -> None:
    username = auth.normalize_username(args.username)
    if not auth.USERNAME_RE.match(username):
        sys.exit("Benutzername: nur Kleinbuchstaben, Ziffern und . _ @ + - erlaubt.")
    if session.exec(select(User).where(User.username == username)).first():
        sys.exit(f"Der Benutzer {username} existiert bereits.")
    user = User(username=username, role=args.role, display_name=args.name,
                auth_source=AuthSource.ENTRA if args.entra else AuthSource.LOCAL)
    if not args.entra:
        user.password_hash = auth.hash_password(_read_password(args, username))
        user.password_changed_at = utcnow()
    session.add(user)
    session.commit()
    kind = "Entra-Benutzer (Anmeldung über Microsoft)" if args.entra else "Lokaler Benutzer"
    print(f"{kind} {username} mit Rolle {args.role} angelegt.")


def set_password(session: Session, args) -> None:
    username = auth.normalize_username(args.username)
    user = session.exec(select(User).where(User.username == username)).first()
    if user is None:
        sys.exit(f"Benutzer {username} nicht gefunden.")
    if user.auth_source != AuthSource.LOCAL:
        sys.exit(f"{username} meldet sich über Entra an und hat kein Passwort.")
    user.password_hash = auth.hash_password(_read_password(args, username))
    user.password_changed_at = utcnow()
    user.is_active = True
    session.add(user)
    auth.end_user_sessions(session, user.id)
    session.commit()
    print(f"Passwort für {username} gesetzt, alle Sitzungen beendet.")


def list_users(session: Session, args) -> None:
    users = session.exec(select(User).order_by(User.username)).all()
    if not users:
        print("Keine Benutzer.")
    for u in users:
        state = "" if u.is_active else "  (deaktiviert)"
        last = u.last_login.strftime("%Y-%m-%d %H:%M") if u.last_login else "nie"
        print(f"{u.username:40} {u.role:7} {u.auth_source:6} letzte Anmeldung: {last}{state}")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="lighthouse-admin", description="Lighthouse-Benutzerverwaltung")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-user", help="Benutzer anlegen")
    p.add_argument("username")
    p.add_argument("--role", choices=Role.ALL, default=Role.ADMIN)
    p.add_argument("--name", help="Anzeigename")
    p.add_argument("--entra", action="store_true", help="Anmeldung über Microsoft Entra (Benutzername = UPN)")
    p.add_argument("--password-stdin", action="store_true", help="Passwort von stdin lesen")
    p.set_defaults(func=create_user)

    p = sub.add_parser("set-password", help="Passwort setzen und Benutzer aktivieren")
    p.add_argument("username")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=set_password)

    p = sub.add_parser("list-users", help="Benutzer auflisten")
    p.set_defaults(func=list_users)

    args = parser.parse_args(argv)
    with Session(get_engine()) as session:
        args.func(session, args)


if __name__ == "__main__":
    main()

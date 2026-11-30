"""Command line administration: users (e.g. the first admin), CVE sync, job queue.

    uv run lighthouse-admin create-user markus --role admin
    uv run lighthouse-admin create-user max.muster@example.org --entra
    uv run lighthouse-admin set-password markus
    uv run lighthouse-admin list-users
    uv run lighthouse-admin cve-sync --wait          # CVE data now (runs in lighthouse-worker)
    uv run lighthouse-admin jobs                     # queue, failures, workers
"""

import argparse
import getpass
import json
import sys
import time

from sqlmodel import Session, select

from . import models  # noqa: F401  (registers tables)
from .db import get_engine
from .models import AuthSource, Job, JobStatus, Role, User, utcnow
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
        last = u.last_login.astimezone().strftime("%Y-%m-%d %H:%M") if u.last_login else "nie"
        print(f"{u.username:40} {u.role:7} {u.auth_source:6} letzte Anmeldung: {last}{state}")


def cve_sync(session: Session, args) -> None:
    from .worker import queue

    job = queue.enqueue(session, "cve.sync", {"full": True} if args.full else {}, dedup_key="cve.sync", priority=40)
    session.commit()
    print(f"Job {job.id} cve.sync angelegt.")
    if not queue.alive_workers(session):
        print("Achtung: kein lighthouse-worker aktiv. Starten mit: uv run lighthouse-worker")
    if not args.wait:
        return
    # wait until the sync and everything it fanned out (per ecosystem, KEV, matching) is done
    kinds = ["cve.sync", "cve.sync_ecosystem", "cve.kev", "cve.match_host"]
    last = None
    while True:
        session.expire_all()
        active = session.exec(select(Job).where(Job.kind.in_(kinds),
                                                Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))).all()
        failed = session.exec(select(Job).where(Job.kind.in_(kinds), Job.status == JobStatus.FAILED,
                                                Job.id >= job.id)).all()
        line = ", ".join(f"{j.kind}{'*' if j.status == JobStatus.RUNNING else ''}"
                         + (f" ({j.progress})" if j.progress else "") for j in active[:4])
        if line != last and line:
            print("  " + line + (f" … +{len(active) - 4}" if len(active) > 4 else ""))
            last = line
        if not active:
            break
        time.sleep(2)
    for j in failed:
        print(f"FEHLER {j.kind} {j.payload}: {(j.last_error or '').strip().splitlines()[-1:]}")
    print("Fertig." if not failed else "Fertig, mit Fehlern.")
    if failed:
        sys.exit(1)


def show_jobs(session: Session, args) -> None:
    from .worker import queue

    counts = queue.queue_counts(session)
    print("Queue: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) if counts else "Queue: leer")
    workers = queue.alive_workers(session)
    print(f"Worker aktiv: {len(workers)}")
    for w in workers:
        print(f"  {w.id}  seit {w.started_at.astimezone():%Y-%m-%d %H:%M}  Job: {w.current_job_id or '-'}")
    stmt = select(Job).where(Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING, JobStatus.FAILED]))
    for j in session.exec(stmt.order_by(Job.id.desc()).limit(args.limit)).all():
        err = (j.last_error or "").strip().splitlines()[-1:] if j.status == JobStatus.FAILED else ""
        print(f"  #{j.id:<6} {j.status:8} {j.kind:20} {json.loads(j.payload or '{}')} {j.progress or ''} {err or ''}")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="lighthouse-admin", description="Lighthouse: Benutzer, CVE-Daten, Jobs")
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

    p = sub.add_parser("cve-sync", help="CVE-Daten jetzt aktualisieren (Job für lighthouse-worker)")
    p.add_argument("--full", action="store_true", help="komplett neu laden statt nur Änderungen")
    p.add_argument("--wait", action="store_true", help="warten, bis Sync und Abgleich fertig sind")
    p.set_defaults(func=cve_sync)

    p = sub.add_parser("jobs", help="Job-Queue und Worker anzeigen")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=show_jobs)

    args = parser.parse_args(argv)
    with Session(get_engine()) as session:
        args.func(session, args)


if __name__ == "__main__":
    main()

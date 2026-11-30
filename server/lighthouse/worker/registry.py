"""Task registry: ``@task("cve.sync")`` turns a function into a job handler."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field

from sqlalchemy import Engine, update
from sqlalchemy.exc import OperationalError
from sqlmodel import Session

from ..models import Job
from . import queue


@dataclass
class JobContext:
    """Passed to handlers. ``session`` is the handler's own session (it may commit in chunks);
    the job is marked done after the handler returns."""

    session: Session
    job: Job
    engine: Engine
    worker_id: str
    payload: dict = field(default_factory=dict)

    def progress(self, text: str) -> None:
        """Short status text for the UI, written on a separate connection so it is visible at once.

        Best effort: on SQLite the handler's own open write transaction would block it (and
        wait for itself), so it only waits briefly and skips the update if the DB is locked."""
        sqlite = self.engine.dialect.name == "sqlite"
        with self.engine.connect() as conn:
            if sqlite:
                conn.exec_driver_sql("PRAGMA busy_timeout=200")
            try:
                conn.execute(update(Job).where(Job.id == self.job.id).values(progress=text[:255]))
                conn.commit()
            except OperationalError:
                conn.rollback()
            finally:
                if sqlite:
                    conn.exec_driver_sql("PRAGMA busy_timeout=30000")

    def enqueue(self, kind: str, payload: dict | None = None, **kw) -> Job:
        return queue.enqueue(self.session, kind, payload, **kw)


class PermanentError(Exception):
    """Fail the job without retries (e.g. invalid payload)."""


Handler = Callable[[JobContext], None]
TASKS: dict[str, Handler] = {}


def task(kind: str) -> Callable[[Handler], Handler]:
    def register(fn: Handler) -> Handler:
        TASKS[kind] = fn
        return fn
    return register


def load_tasks() -> dict[str, Handler]:
    """Import all modules that define tasks."""
    from . import builtin  # noqa: F401
    from ..services import mail  # noqa: F401
    from ..services.cve import tasks  # noqa: F401
    from ..services.remediation import tasks as remediation_tasks  # noqa: F401

    return TASKS


def payload_of(job: Job) -> dict:
    try:
        return json.loads(job.payload or "{}")
    except ValueError:
        return {}

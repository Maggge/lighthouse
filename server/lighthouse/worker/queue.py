"""Database-backed job queue, portable between SQLite and MariaDB.

Claiming uses an optimistic UPDATE (``... WHERE id = :id AND status = 'queued'``): of several
workers racing for the same job exactly one gets rowcount 1. No SKIP LOCKED needed, so it works
on SQLite as well; on MariaDB any number of workers can run in parallel.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from fnmatch import fnmatch

from sqlalchemy import delete, func, or_, update
from sqlmodel import Session, select

from ..models import Job, JobSchedule, JobStatus, Worker, as_utc, utcnow

DEFAULT_LEASE = timedelta(minutes=5)
WORKER_ALIVE = timedelta(minutes=2)  # heartbeat age after which a worker counts as gone
BACKOFF_BASE_S = 30


def enqueue(session: Session, kind: str, payload: dict | None = None, *, dedup_key: str | None = None,
            priority: int = 100, run_after: datetime | None = None, max_attempts: int = 5,
            reschedule: bool = False) -> Job:
    """Add a job (the caller commits, so it is part of the caller's transaction).

    With ``dedup_key`` nothing is added while a queued job with the same key exists;
    that job is returned instead (moved forward if this request is more urgent, or moved to
    ``run_after`` with ``reschedule``)."""
    now = utcnow()
    if dedup_key:
        existing = session.exec(
            select(Job).where(Job.dedup_key == dedup_key, Job.status == JobStatus.QUEUED)
        ).first()
        if existing is not None:
            if reschedule:
                existing.run_after = run_after or now
            elif run_after is None and as_utc(existing.run_after) > now:
                existing.run_after = now
            existing.priority = min(existing.priority, priority)
            session.add(existing)
            return existing
    job = Job(kind=kind, payload=json.dumps(payload or {}, sort_keys=True), dedup_key=dedup_key,
              priority=priority, run_after=run_after or now, max_attempts=max_attempts, created_at=now)
    session.add(job)
    session.flush()
    return job


def cancel(session: Session, dedup_key: str) -> int:
    """Remove queued (not yet started) jobs with this key. The caller commits."""
    return session.exec(delete(Job).where(Job.dedup_key == dedup_key, Job.status == JobStatus.QUEUED)).rowcount or 0


def kind_filter(patterns: list[str] | None):
    """SQL condition for job kinds; patterns like "cve.*" or exact names."""
    if not patterns:
        return None
    conds = []
    for p in patterns:
        if p.endswith("*"):
            conds.append(Job.kind.like(p[:-1].replace("%", r"\%").replace("_", r"\_") + "%", escape="\\"))
        else:
            conds.append(Job.kind == p)
    return or_(*conds)


def claim(session: Session, worker_id: str, kinds: list[str] | None = None,
          lease: timedelta = DEFAULT_LEASE) -> Job | None:
    """Take the next due job. Commits."""
    now = utcnow()
    stmt = (select(Job.id).where(Job.status == JobStatus.QUEUED, Job.run_after <= now)
            .order_by(Job.priority, Job.id).limit(20))
    cond = kind_filter(kinds)
    if cond is not None:
        stmt = stmt.where(cond)
    candidates = list(session.exec(stmt).all())
    session.rollback()  # end the read transaction (SQLite: don't hold a snapshot)
    for job_id in candidates:
        result = session.exec(
            update(Job)
            .where(Job.id == job_id, Job.status == JobStatus.QUEUED)
            .values(status=JobStatus.RUNNING, locked_by=worker_id, locked_until=now + lease,
                    started_at=now, attempts=Job.attempts + 1, progress=None)
        )
        session.commit()
        if result.rowcount == 1:
            return session.get(Job, job_id)
    return None


def complete(session: Session, job_id: int) -> None:
    session.exec(update(Job).where(Job.id == job_id).values(
        status=JobStatus.DONE, finished_at=utcnow(), locked_by=None, locked_until=None, last_error=None))
    session.commit()


def backoff(attempts: int) -> timedelta:
    return timedelta(seconds=BACKOFF_BASE_S * 2 ** max(0, attempts - 1))


def fail(session: Session, job_id: int, error: str, retry: bool = True) -> str:
    """Record a failure: retry later with exponential backoff, or give up. Returns the new status."""
    job = session.get(Job, job_id)
    if job is None:
        return JobStatus.FAILED
    now = utcnow()
    job.last_error = error[-4000:]
    job.locked_by = None
    job.locked_until = None
    if retry and job.attempts < job.max_attempts:
        job.status = JobStatus.QUEUED
        job.run_after = now + backoff(job.attempts)
    else:
        job.status = JobStatus.FAILED
        job.finished_at = now
    session.add(job)
    session.commit()
    return job.status


def extend_leases(session: Session, worker_id: str, job_ids: list[int], lease: timedelta = DEFAULT_LEASE) -> None:
    if job_ids:
        session.exec(update(Job).where(Job.id.in_(job_ids), Job.locked_by == worker_id,
                                       Job.status == JobStatus.RUNNING).values(locked_until=utcnow() + lease))
        session.commit()


def requeue_stale(session: Session) -> int:
    """Jobs whose worker died (lease expired) go back to the queue, or fail after max_attempts."""
    now = utcnow()
    stale = session.exec(select(Job).where(Job.status == JobStatus.RUNNING, Job.locked_until < now)).all()
    for job in stale:
        job.last_error = f"Worker {job.locked_by} hat den Job nicht beendet (abgestürzt?)"
        job.locked_by = None
        job.locked_until = None
        if job.attempts < job.max_attempts:
            job.status = JobStatus.QUEUED
            job.run_after = now
        else:
            job.status = JobStatus.FAILED
            job.finished_at = now
        session.add(job)
    session.commit()
    return len(stale)


def set_progress(session: Session, job_id: int, text: str) -> None:
    session.exec(update(Job).where(Job.id == job_id).values(progress=text[:255]))
    session.commit()


# --------------------------------------------------------------------------- schedules


def ensure_schedule(session: Session, name: str, kind: str, interval_seconds: int,
                    payload: dict | None = None, enabled: bool = True) -> None:
    """Create or update a recurring job definition (keeps next_run_at of existing ones)."""
    row = session.get(JobSchedule, name)
    if row is None:
        row = JobSchedule(name=name, kind=kind, interval_seconds=interval_seconds,
                          payload=json.dumps(payload or {}), next_run_at=utcnow(), enabled=enabled)
    else:
        if row.interval_seconds != interval_seconds:
            # interval shortened: don't wait for the old, longer one
            row.next_run_at = min(as_utc(row.next_run_at), utcnow() + timedelta(seconds=interval_seconds))
        row.kind, row.interval_seconds, row.enabled = kind, interval_seconds, enabled
        row.payload = json.dumps(payload or {})
    session.add(row)
    session.commit()


def run_schedules(session: Session, kinds: list[str] | None = None) -> list[str]:
    """Enqueue due recurring jobs. Several workers may call this concurrently: the optimistic
    UPDATE of next_run_at lets exactly one of them enqueue. Returns the names enqueued here."""
    now = utcnow()
    due = session.exec(select(JobSchedule).where(JobSchedule.enabled, JobSchedule.next_run_at <= now)).all()
    session.rollback()
    enqueued = []
    for sched in due:
        if kinds and not any(fnmatch(sched.kind, p) for p in kinds):
            continue
        old = sched.next_run_at
        result = session.exec(
            update(JobSchedule)
            .where(JobSchedule.name == sched.name, JobSchedule.next_run_at == old)
            .values(next_run_at=now + timedelta(seconds=sched.interval_seconds))
        )
        if result.rowcount == 1:
            # same key as a manual start (e.g. "Jetzt aktualisieren"): never two queued syncs
            enqueue(session, sched.kind, json.loads(sched.payload or "{}"), dedup_key=sched.kind)
            enqueued.append(sched.name)
        session.commit()
    return enqueued


# --------------------------------------------------------------------------- workers


def worker_heartbeat(session: Session, worker: Worker, current_job_id: int | None = None) -> None:
    row = session.get(Worker, worker.id) or worker
    row.last_heartbeat = utcnow()
    row.current_job_id = current_job_id
    session.add(row)
    session.commit()


def remove_worker(session: Session, worker_id: str) -> None:
    session.exec(delete(Worker).where(Worker.id == worker_id))
    session.commit()


def alive_workers(session: Session) -> list[Worker]:
    since = utcnow() - WORKER_ALIVE
    return list(session.exec(select(Worker).where(Worker.last_heartbeat >= since).order_by(Worker.started_at)).all())


def cleanup(session: Session, done_days: int = 7, failed_days: int = 30) -> int:
    now = utcnow()
    n = session.exec(delete(Job).where(Job.status == JobStatus.DONE,
                                       Job.finished_at < now - timedelta(days=done_days))).rowcount or 0
    n += session.exec(delete(Job).where(Job.status == JobStatus.FAILED,
                                        Job.finished_at < now - timedelta(days=failed_days))).rowcount or 0
    # workers that vanished without unregistering
    session.exec(delete(Worker).where(Worker.last_heartbeat < now - timedelta(days=1)))
    session.commit()
    return n


def queue_counts(session: Session, kinds: list[str] | None = None) -> dict[str, int]:
    stmt = select(Job.status, func.count()).group_by(Job.status)
    cond = kind_filter(kinds)
    if cond is not None:
        stmt = stmt.where(cond)
    return dict(session.exec(stmt).all())

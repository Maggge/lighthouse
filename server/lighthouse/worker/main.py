"""lighthouse-worker: runs queued jobs (CVE sync and matching, later mail …).

    uv run lighthouse-worker                     # all job kinds, 2 threads
    uv run lighthouse-worker --concurrency 4
    uv run lighthouse-worker --kinds 'cve.*'     # only CVE jobs
    uv run lighthouse-worker --once              # process what is due, then exit

Start as many as you like (also on other machines with access to the database).
"""

from __future__ import annotations

import argparse
import logging
import os
import secrets
import signal
import socket
import threading
import time
import traceback
from datetime import timedelta
from fnmatch import fnmatch

from sqlalchemy import Engine
from sqlmodel import Session

from .. import models  # noqa: F401  (registers tables)
from ..config import get_settings
from ..db import get_engine
from ..models import Job, Worker
from . import queue
from .registry import JobContext, PermanentError, load_tasks, payload_of

log = logging.getLogger("lighthouse.worker")
MAINTENANCE_INTERVAL_S = 15


def ensure_default_schedules(session: Session) -> None:
    settings = get_settings()
    hours = settings.cve_sync_hours
    queue.ensure_schedule(session, "cve.sync", "cve.sync", interval_seconds=max(1, hours) * 3600, enabled=hours > 0)
    queue.ensure_schedule(session, "jobs.cleanup", "jobs.cleanup", interval_seconds=24 * 3600)
    queue.ensure_schedule(session, "remediation.sweep", "remediation.sweep", interval_seconds=15 * 60)


class WorkerProcess:
    def __init__(self, engine: Engine | None = None, kinds: list[str] | None = None, concurrency: int = 2,
                 poll_interval: float = 2.0, lease: timedelta = queue.DEFAULT_LEASE):
        self.engine = engine or get_engine()
        tasks = load_tasks()
        self.kinds = [k for k in tasks if not kinds or any(fnmatch(k, p) for p in kinds)]
        if not self.kinds:
            raise SystemExit(f"no tasks match {kinds}; known: {', '.join(sorted(tasks))}")
        self.tasks = tasks
        self.concurrency = max(1, concurrency)
        self.poll_interval = poll_interval
        self.lease = lease
        self.id = f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(3)}"[:128]
        self.stop = threading.Event()
        self._running: dict[int, int] = {}  # thread ident -> job id
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- lifecycle

    def _register(self) -> None:
        with Session(self.engine) as s:
            worker = Worker(id=self.id, hostname=socket.gethostname()[:255], pid=os.getpid(),
                            kinds=",".join(self.kinds)[:255])
            queue.worker_heartbeat(s, worker)
            ensure_default_schedules(s)

    def _unregister(self) -> None:
        with Session(self.engine) as s:
            queue.remove_worker(s, self.id)

    def maintenance(self) -> None:
        """Heartbeat, lease extension, crash recovery, schedules."""
        with self._lock:
            running = list(self._running.values())
        with Session(self.engine) as s:
            queue.worker_heartbeat(s, Worker(id=self.id, hostname="", pid=0), running[0] if running else None)
            queue.extend_leases(s, self.id, running, self.lease)
            n = queue.requeue_stale(s)
            if n:
                log.warning("requeued %d job(s) of crashed workers", n)
            for name in queue.run_schedules(s, self.kinds):
                log.info("scheduled job %s enqueued", name)

    # ---------------------------------------------------------------- jobs

    def execute(self, job: Job) -> str:
        handler = self.tasks[job.kind]
        started = time.monotonic()
        log.info("job %s %s (attempt %d) started", job.id, job.kind, job.attempts)
        with self._lock:
            self._running[threading.get_ident()] = job.id
        try:
            with Session(self.engine) as session:
                ctx = JobContext(session=session, job=job, engine=self.engine, worker_id=self.id,
                                 payload=payload_of(job))
                try:
                    handler(ctx)
                    session.commit()
                except Exception:
                    session.rollback()
                    raise
        except PermanentError as exc:
            with Session(self.engine) as s:
                status = queue.fail(s, job.id, str(exc), retry=False)
            log.error("job %s %s failed permanently: %s", job.id, job.kind, exc)
            return status
        except Exception:  # noqa: BLE001
            error = traceback.format_exc()
            with Session(self.engine) as s:
                status = queue.fail(s, job.id, error)
            log.error("job %s %s failed (%s):\n%s", job.id, job.kind, status, error)
            return status
        finally:
            with self._lock:
                self._running.pop(threading.get_ident(), None)
        with Session(self.engine) as s:
            queue.complete(s, job.id)
        log.info("job %s %s done in %.1fs", job.id, job.kind, time.monotonic() - started)
        return "done"

    def next_job(self) -> Job | None:
        with Session(self.engine) as s:
            return queue.claim(s, self.id, self.kinds, self.lease)

    def _work_loop(self) -> None:
        while not self.stop.is_set():
            try:
                job = self.next_job()
            except Exception:  # noqa: BLE001  (DB briefly unavailable, locked …)
                log.exception("could not fetch a job")
                self.stop.wait(self.poll_interval * 5)
                continue
            if job is None:
                self.stop.wait(self.poll_interval)
            else:
                self.execute(job)

    def run(self) -> None:
        self._register()
        log.info("worker %s started: %d thread(s), jobs: %s", self.id, self.concurrency, ", ".join(self.kinds))
        threads = [threading.Thread(target=self._work_loop, name=f"job-{i}", daemon=True)
                   for i in range(self.concurrency)]
        for t in threads:
            t.start()
        try:
            while not self.stop.is_set():
                try:
                    self.maintenance()
                except Exception:  # noqa: BLE001
                    log.exception("maintenance failed")
                self.stop.wait(MAINTENANCE_INTERVAL_S)
        finally:
            self.stop.set()
            log.info("stopping: waiting for running jobs to finish")
            for t in threads:
                t.join()
            self._unregister()
            log.info("worker %s stopped", self.id)

    def run_once(self, max_jobs: int = 10_000) -> int:
        """Process everything that is due right now (tests, cron). Returns the number of jobs run."""
        self._register()
        count = 0
        try:
            self.maintenance()
            while count < max_jobs:
                job = self.next_job()
                if job is None:
                    break
                self.execute(job)
                count += 1
        finally:
            self._unregister()
        return count


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="lighthouse-worker", description="Lighthouse background worker")
    ap.add_argument("-c", "--concurrency", type=int, default=2, help="parallel jobs (threads), default 2")
    ap.add_argument("--kinds", help="comma separated job kinds/patterns, e.g. 'cve.*,mail.*' (default: all)")
    ap.add_argument("--once", action="store_true", help="run due jobs, then exit")
    ap.add_argument("--poll", type=float, default=2.0, help="seconds between queue polls when idle")
    ap.add_argument("--lease", type=int, default=int(queue.DEFAULT_LEASE.total_seconds()),
                    help="seconds after which jobs of a crashed worker are taken over (default 300)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)

    kinds = [k.strip() for k in args.kinds.split(",") if k.strip()] if args.kinds else None
    worker = WorkerProcess(kinds=kinds, concurrency=args.concurrency, poll_interval=args.poll,
                           lease=timedelta(seconds=max(30, args.lease)))
    if args.once:
        n = worker.run_once()
        log.info("%d job(s) processed", n)
        return

    def on_signal(signum, _frame):
        log.info("signal %s received", signal.Signals(signum).name)
        worker.stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    worker.run()


if __name__ == "__main__":
    main()

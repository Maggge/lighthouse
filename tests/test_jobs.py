import time
from datetime import timedelta

import pytest
from sqlmodel import Session, select

from conftest import MACHINE_ID
from lighthouse.models import Host, Job, JobSchedule, JobStatus, Worker, utcnow
from lighthouse.schemas.report import ScanReport
from lighthouse.services.ingest import ingest_report
from lighthouse.worker import queue
from lighthouse.worker.main import WorkerProcess
from lighthouse.worker.registry import TASKS, PermanentError, task

CALLS: list[dict] = []


@pytest.fixture(autouse=True)
def test_tasks():
    CALLS.clear()

    @task("test.echo")
    def echo(ctx):
        CALLS.append(ctx.payload)

    @task("test.fail")
    def fail(ctx):
        raise RuntimeError("kaputt")

    @task("test.permanent")
    def permanent(ctx):
        raise PermanentError("ungültig")

    @task("test.fanout")
    def fanout(ctx):
        # holds an open write transaction (SQLite!) while reporting progress
        ctx.enqueue("test.echo", {"from": "fanout"})
        ctx.progress("halb fertig")

    yield
    for kind in ("test.echo", "test.fail", "test.permanent", "test.fanout"):
        TASKS.pop(kind, None)


def test_enqueue_dedup(engine):
    with Session(engine) as s:
        a = queue.enqueue(s, "test.echo", {"n": 1}, dedup_key="k")
        b = queue.enqueue(s, "test.echo", {"n": 2}, dedup_key="k", priority=10)
        s.commit()
        assert a.id == b.id and b.priority == 10
        assert len(s.exec(select(Job)).all()) == 1
        # a running job does not block a new one with the same key
        assert queue.claim(s, "w1").id == a.id
        c = queue.enqueue(s, "test.echo", dedup_key="k")
        s.commit()
        assert c.id != a.id


def test_claim_is_exclusive(engine):
    with Session(engine) as s:
        job = queue.enqueue(s, "test.echo")
        s.commit()
        job_id = job.id
    with Session(engine) as s1, Session(engine) as s2:
        first = queue.claim(s1, "w1")
        second = queue.claim(s2, "w2")
    assert first.id == job_id and first.locked_by == "w1" and first.attempts == 1
    assert second is None


def test_claim_respects_kinds_priority_and_run_after(engine):
    with Session(engine) as s:
        queue.enqueue(s, "mail.send", priority=1)
        later = queue.enqueue(s, "cve.sync", run_after=utcnow() + timedelta(hours=1))
        low = queue.enqueue(s, "cve.match_host", priority=200)
        high = queue.enqueue(s, "cve.kev", priority=10)
        s.commit()
        assert queue.claim(s, "w", ["cve.*"]).id == high.id
        assert queue.claim(s, "w", ["cve.*"]).id == low.id
        assert queue.claim(s, "w", ["cve.*"]) is None  # later is not due, mail is not ours
        assert later.id


def test_retry_with_backoff_then_failed(engine):
    with Session(engine) as s:
        job = queue.enqueue(s, "test.fail", max_attempts=2)
        s.commit()
        queue.claim(s, "w")
        assert queue.fail(s, job.id, "boom") == JobStatus.QUEUED
        s.refresh(job)
        assert job.run_after > utcnow() + timedelta(seconds=25)
        assert queue.claim(s, "w") is None  # backoff
        job.run_after = utcnow()
        s.add(job)
        s.commit()
        queue.claim(s, "w")
        assert queue.fail(s, job.id, "boom") == JobStatus.FAILED


def test_crashed_worker_jobs_are_requeued(engine):
    with Session(engine) as s:
        job = queue.enqueue(s, "test.echo")
        s.commit()
        queue.claim(s, "dead-worker", lease=timedelta(seconds=-1))
        assert queue.requeue_stale(s) == 1
        s.refresh(job)
        assert job.status == JobStatus.QUEUED and job.locked_by is None and "abgestürzt" in job.last_error
        assert queue.claim(s, "w2").id == job.id


def test_schedule_enqueues_once_for_several_workers(engine):
    with Session(engine) as s:
        queue.ensure_schedule(s, "nightly", "test.echo", interval_seconds=3600)
    with Session(engine) as s1, Session(engine) as s2:
        assert queue.run_schedules(s1) == ["nightly"]
        assert queue.run_schedules(s2) == []
    with Session(engine) as s:
        jobs = s.exec(select(Job).where(Job.kind == "test.echo")).all()
        assert len(jobs) == 1 and jobs[0].dedup_key == "test.echo"
        assert s.get(JobSchedule, "nightly").next_run_at > utcnow() + timedelta(minutes=59)


def test_worker_runs_jobs(engine):
    with Session(engine) as s:
        ok = queue.enqueue(s, "test.echo", {"x": 1})
        bad = queue.enqueue(s, "test.permanent")
        retry = queue.enqueue(s, "test.fail")
        unknown = queue.enqueue(s, "other.kind")
        s.commit()
        ids = ok.id, bad.id, retry.id, unknown.id
    worker = WorkerProcess(engine=engine, kinds=["test.*"])
    assert worker.run_once() == 3
    with Session(engine) as s:
        status = {j.id: j for j in s.exec(select(Job)).all()}
        assert status[ids[0]].status == JobStatus.DONE and CALLS == [{"x": 1}]
        assert status[ids[1]].status == JobStatus.FAILED and status[ids[1]].last_error == "ungültig"
        assert status[ids[2]].status == JobStatus.QUEUED and "kaputt" in status[ids[2]].last_error
        assert status[ids[3]].status == JobStatus.QUEUED  # no handler in this worker
        assert s.exec(select(Worker)).all() == []  # unregistered after run_once


def test_progress_does_not_block_on_sqlite(engine):
    with Session(engine) as s:
        queue.enqueue(s, "test.fanout")
        s.commit()
    started = time.monotonic()
    WorkerProcess(engine=engine, kinds=["test.*"]).run_once()
    assert time.monotonic() - started < 5  # used to wait 30 s for its own lock
    assert CALLS == [{"from": "fanout"}]


def test_scan_enqueues_cve_matching_in_same_transaction(client, engine, agent_headers, report):
    r = client.post("/api/v1/agent/scan", json=report, headers=agent_headers)
    host_id = r.json()["host_id"]
    with Session(engine) as s:
        jobs = s.exec(select(Job).where(Job.kind == "cve.match_host")).all()
        hosts = {json_payload(j)["host_id"] for j in jobs}
        containers = {h.id for h in s.exec(select(Host).where(Host.parent_id == host_id)).all()}
        assert hosts == {host_id} | containers
    # a second scan does not pile up jobs
    client.post("/api/v1/agent/scan", json=report, headers=agent_headers)
    with Session(engine) as s:
        assert len(s.exec(select(Job).where(Job.kind == "cve.match_host")).all()) == len(hosts)

    # rolled back scan -> no job
    with Session(engine) as s:
        for j in s.exec(select(Job)).all():
            s.delete(j)
        s.commit()
        host = s.exec(select(Host).where(Host.machine_id == MACHINE_ID)).one()
        ingest_report(s, host, ScanReport.model_validate(report))
        s.rollback()
        assert s.exec(select(Job)).all() == []


def test_jobs_api_and_worker_warning(client, admin, engine):
    status = client.get("/api/v1/jobs/status", headers=admin).json()
    assert status["workers"] == []
    assert client.get("/api/v1/vulns-feeds", headers=admin).json()["workers"] == []
    with Session(engine) as s:
        job = queue.enqueue(s, "test.permanent")
        s.commit()
        job_id = job.id
    WorkerProcess(engine=engine, kinds=["test.*"]).run_once()
    failed = client.get("/api/v1/jobs?status=failed", headers=admin).json()
    assert [j["id"] for j in failed] == [job_id]
    r = client.post(f"/api/v1/jobs/{job_id}/retry", headers=admin)
    assert r.status_code == 200 and r.json()["status"] == "queued"


def json_payload(job):
    import json

    return json.loads(job.payload)

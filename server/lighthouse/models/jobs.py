from datetime import datetime

from sqlalchemy import Index, Text
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class JobStatus:
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Job(SQLModel, table=True):
    """A unit of work for lighthouse-worker (database-backed queue)."""

    __table_args__ = table_args(Index("ix_job_pick", "status", "run_after", "priority"))

    id: int | None = Field(default=None, primary_key=True)
    kind: str = Field(max_length=64, index=True)  # e.g. cve.sync, cve.match_host, mail.send
    payload: str = Field(default="{}", sa_type=Text)  # JSON
    # at most one *queued* job per key (enqueue skips duplicates)
    dedup_key: str | None = Field(default=None, max_length=191, index=True)
    status: str = Field(default=JobStatus.QUEUED, max_length=16)
    priority: int = 100  # lower runs first
    run_after: datetime = Field(default_factory=utcnow)
    attempts: int = 0
    max_attempts: int = 5
    locked_by: str | None = Field(default=None, max_length=128)
    locked_until: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    last_error: str | None = Field(default=None, sa_type=Text)
    # short progress text for the UI, e.g. "Debian: 12000/48000 Datensätze"
    progress: str | None = Field(default=None, max_length=255)


class JobSchedule(SQLModel, table=True):
    """Recurring job. Workers race for due entries; exactly one enqueues the job."""

    __tablename__ = "job_schedule"
    __table_args__ = table_args()

    name: str = Field(primary_key=True, max_length=64)
    kind: str = Field(max_length=64)
    payload: str = Field(default="{}", sa_type=Text)
    interval_seconds: int
    next_run_at: datetime = Field(default_factory=utcnow)
    enabled: bool = True


class Worker(SQLModel, table=True):
    """Running lighthouse-worker process (heartbeat), shown in the UI."""

    __table_args__ = table_args()

    id: str = Field(primary_key=True, max_length=128)  # hostname:pid:random
    hostname: str = Field(max_length=255)
    pid: int
    kinds: str | None = Field(default=None, max_length=255)
    started_at: datetime = Field(default_factory=utcnow)
    last_heartbeat: datetime = Field(default_factory=utcnow, index=True)
    current_job_id: int | None = None

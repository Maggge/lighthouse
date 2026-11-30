"""Job queue and workers (admins only, for troubleshooting)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlmodel import select

from ..models import Job, JobStatus, utcnow
from ..security import SessionDep, require_admin
from ..worker import queue
from .vulns import JobInfo, WorkerInfo, job_info

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"], dependencies=[Depends(require_admin)])


class QueueStatus(BaseModel):
    counts: dict[str, int]
    workers: list[WorkerInfo]


@router.get("/status", response_model=QueueStatus)
def queue_status(session: SessionDep):
    return QueueStatus(
        counts=queue.queue_counts(session),
        workers=[WorkerInfo.model_validate(w, from_attributes=True) for w in queue.alive_workers(session)],
    )


@router.get("", response_model=list[JobInfo])
def list_jobs(
    session: SessionDep,
    status_: str | None = Query(None, alias="status", description="queued | running | done | failed"),
    kind: str | None = Query(None, description="e.g. cve.sync or cve.*"),
    limit: int = Query(100, le=1000),
):
    stmt = select(Job)
    if status_:
        stmt = stmt.where(Job.status == status_)
    if kind:
        stmt = stmt.where(queue.kind_filter([kind]))
    return [job_info(j) for j in session.exec(stmt.order_by(Job.id.desc()).limit(limit)).all()]


@router.post("/{job_id}/retry", response_model=JobInfo)
def retry_job(job_id: int, session: SessionDep):
    """Put a failed job back into the queue."""
    job = session.get(Job, job_id)
    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Job nicht gefunden")
    if job.status != JobStatus.FAILED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nur fehlgeschlagene Jobs können wiederholt werden")
    job.status, job.attempts, job.run_after, job.finished_at = JobStatus.QUEUED, 0, utcnow(), None
    session.add(job)
    session.commit()
    session.refresh(job)
    return job_info(job)

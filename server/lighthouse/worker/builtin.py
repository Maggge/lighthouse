"""Housekeeping tasks."""

from . import queue
from .registry import JobContext, task


@task("jobs.cleanup")
def cleanup_jobs(ctx: JobContext) -> None:
    removed = queue.cleanup(ctx.session)
    ctx.progress(f"{removed} alte Jobs gelöscht")

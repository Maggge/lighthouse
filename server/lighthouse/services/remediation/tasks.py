"""Worker jobs of the update runs (registered via load_tasks)."""

from ...models import Host
from ...worker.registry import JobContext, task
from . import planner


@task("remediation.trigger")
def remediation_trigger(ctx: JobContext) -> None:
    planner.trigger(ctx.session, int(ctx.payload["id"]))


@task("remediation.prescan")
def remediation_prescan(ctx: JobContext) -> None:
    planner.prescan(ctx.session, int(ctx.payload["id"]))


@task("remediation.rescan")
def remediation_rescan(ctx: JobContext) -> None:
    planner.rescan(ctx.session, int(ctx.payload["id"]))


@task("remediation.deadline")
def remediation_deadline(ctx: JobContext) -> None:
    planner.deadline(ctx.session, int(ctx.payload["id"]))


@task("remediation.sweep")
def remediation_sweep(ctx: JobContext) -> None:
    counts = planner.sweep(ctx.session)
    ctx.progress(", ".join(f"{k}: {v}" for k, v in counts.items() if v) or "nichts zu tun")


@task("remediation.plan_host")
def remediation_plan_host(ctx: JobContext) -> None:
    """After a policy change: plan what the policy now covers."""
    host = ctx.session.get(Host, ctx.payload.get("host_id"))
    if host is not None:
        planner.plan_auto(ctx.session, host)
        ctx.session.commit()

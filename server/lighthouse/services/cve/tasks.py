"""Worker jobs of the CVE tracker."""

from __future__ import annotations

import logging

from sqlmodel import Session, select

from ...models import FeedState, Host, utcnow
from ...worker.registry import JobContext, PermanentError, task
from ..remediation import planner
from . import matcher, sync
from .ecosystems import SOURCES, Target, target_for, target_key

log = logging.getLogger(__name__)


def fleet(session: Session) -> dict[str, dict[Target, list[int]]]:
    """OSV base -> release -> ids of active hosts/containers running it."""
    bases: dict[str, dict[Target, list[int]]] = {}
    for host_id, os_id, version in session.exec(
        select(Host.id, Host.os_id, Host.os_version_id).where(Host.is_active)
    ).all():
        target = target_for(os_id, version)
        if target is not None:
            bases.setdefault(target.base, {}).setdefault(target, []).append(host_id)
    return bases


def fleet_bases(session: Session) -> dict[str, list[int]]:
    """OSV base -> ids of active hosts/containers that need it."""
    return {base: [h for ids in rel.values() for h in ids] for base, rel in fleet(session).items()}


def enqueue_matches(ctx_or_session, host_ids: list[int], priority: int = 120) -> None:
    from ...worker.queue import enqueue

    session = ctx_or_session.session if isinstance(ctx_or_session, JobContext) else ctx_or_session
    for host_id in host_ids:
        enqueue(session, "cve.match_host", {"host_id": host_id}, dedup_key=f"cve.match_host:{host_id}",
                priority=priority)


@task("cve.sync")
def cve_sync(ctx: JobContext) -> None:
    """Fan out: one job per needed OSV ecosystem plus the KEV catalog."""
    full = bool(ctx.payload.get("full"))
    bases = fleet_bases(ctx.session)
    ctx.progress(f"{len(bases)} Quellen: {', '.join(sorted(bases)) or 'keine'}")
    for base in sorted(bases):
        ctx.enqueue("cve.sync_ecosystem", {"base": base, "full": full}, dedup_key=f"cve.sync_ecosystem:{base}",
                    priority=50)
    ctx.enqueue("cve.kev", {}, dedup_key="cve.kev", priority=60)


@task("cve.sync_ecosystem")
def cve_sync_ecosystem(ctx: JobContext) -> None:
    base = ctx.payload.get("base")
    if base not in SOURCES:
        raise PermanentError(f"unknown OSV ecosystem {base!r}")
    targets = list(fleet(ctx.session).get(base, {}))
    if not targets:
        ctx.progress(f"{base}: kein Host mehr, übersprungen")
        return
    try:
        result = sync.sync_ecosystem(ctx.session, base, targets, full=bool(ctx.payload.get("full")),
                                     progress=ctx.progress)
    except Exception as exc:
        ctx.session.rollback()
        with Session(ctx.engine) as s:  # keep the error visible in the feed status
            feed = s.get(FeedState, f"osv:{base}") or FeedState(name=f"osv:{base}")
            feed.last_error = f"{type(exc).__name__}: {exc}"[:2000]
            feed.last_sync_at = utcnow()
            s.add(feed)
            s.commit()
        raise
    log.info("%s: %s sync, %d records, %d removed, %d CVEs touched", base, result.mode, result.records,
             result.removed, len(result.touched_cves))
    if result.mode != "unchanged":
        enqueue_matches(ctx, fleet_bases(ctx.session).get(base, []))
    ctx.progress(f"{base}: {result.records} Datensätze ({result.mode})")


@task("cve.kev")
def cve_kev(ctx: JobContext) -> None:
    n = sync.sync_kev(ctx.session)
    ctx.progress(f"{n} aktiv ausgenutzte CVEs")


@task("cve.match_host")
def cve_match_host(ctx: JobContext) -> None:
    host = ctx.session.get(Host, ctx.payload.get("host_id"))
    if host is None:
        return  # deleted meanwhile
    target = target_for(host.os_id, host.os_version_id)
    if target is not None and target_key(target) not in sync.stored_targets(ctx.session, target.base):
        # first host of this release (or never synced): load its data, the sync re-runs this match
        ctx.enqueue("cve.sync_ecosystem", {"base": target.base}, dedup_key=f"cve.sync_ecosystem:{target.base}",
                    priority=50)
    result = matcher.match_host(ctx.session, host)
    # update runs of this target: obsolete before the window, verified after the update, new ones
    planner.after_match(ctx.session, host)
    ctx.session.commit()
    name = host.container_name or host.hostname
    ctx.progress(f"{name}: {result.findings} Treffer" if result.target else f"{name}: nicht abgedeckt")

"""CVE tracker: findings per CVE and per host, CVE details, feed/worker status."""

from __future__ import annotations

import json
import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy import case, func, or_
from sqlmodel import Session, select

from ..models import (
    Cve,
    Package,
    FeedState,
    Host,
    HostKind,
    Job,
    JobStatus,
    Severity,
    VulnFinding,
    VulnRecord,
    VulnRecordCve,
)
from ..security import SessionDep, require_admin, require_user
from ..services.cve.ecosystems import package_key, target_for
from ..worker import queue
from .filters import contains_ci

router = APIRouter(prefix="/api/v1", tags=["vulnerabilities"], dependencies=[Depends(require_user)])

SEVERITY_RANK = case(
    *[(VulnFinding.severity == s, i) for i, s in enumerate(Severity.ORDER)], else_=len(Severity.ORDER)
)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def _severity_of(rank: int | None) -> str:
    return Severity.ORDER[rank] if rank is not None and rank < len(Severity.ORDER) else Severity.UNKNOWN


def _parse_severities(value: str | None) -> list[str]:
    return [s for s in (value or "").split(",") if s in Severity.ORDER]


def _finding_filters(stmt, severity: str | None, fixable: bool | None, kev: bool | None, q: str | None,
                     os_id: str | None, host_id: int | None, kind: str | None):
    stmt = stmt.where(Host.is_active)
    if sev := _parse_severities(severity):
        stmt = stmt.where(VulnFinding.severity.in_(sev))
    if fixable is True:
        stmt = stmt.where(VulnFinding.fixed_version.is_not(None))
    elif fixable is False:
        stmt = stmt.where(VulnFinding.fixed_version.is_(None))
    if kev:
        stmt = stmt.where(Cve.kev)
    if q:
        stmt = stmt.where(or_(contains_ci(VulnFinding.cve_id, q.strip()), contains_ci(VulnFinding.package, q.strip())))
    if os_id:
        stmt = stmt.where(Host.os_id == os_id)
    if host_id is not None:
        stmt = stmt.where(VulnFinding.host_id == host_id)
    if kind:
        stmt = stmt.where(Host.kind == kind)
    return stmt


class BinaryPackage(BaseModel):
    """Installed package as the package manager shows it (apt list, rpm -q, apk info)."""

    name: str
    version: str


def binaries_for(session: Session, findings: list[tuple[int, str, str]]) -> dict[tuple[int, str], list[BinaryPackage]]:
    """(host_id, matched package, manager) -> installed binary packages behind it.

    Debian/Ubuntu/Alpine data is per source package (e.g. "brotli"); installed are binary
    packages built from it ("libbrotli1"). For RPM the matched package is the binary itself."""
    wanted = {(h, p) for h, p, _m in findings}
    if not wanted:
        return {}
    host_ids = sorted({h for h, _p in wanted})
    names = sorted({p for _h, p in wanted})
    result: dict[tuple[int, str], list[BinaryPackage]] = {}
    for i in range(0, len(names), 500):
        chunk = names[i:i + 500]
        rows = session.exec(
            select(Package.host_id, Package.manager, Package.name, Package.version, Package.source_name,
                   Package.source_version)
            .where(Package.host_id.in_(host_ids), or_(Package.source_name.in_(chunk), Package.name.in_(chunk)))
            .order_by(Package.name)
        ).all()
        for host_id, manager, name, version, source_name, source_version in rows:
            key = (host_id, package_key(manager, name, version, source_name, source_version)[0])
            if key in wanted:
                lst = result.setdefault(key, [])
                if not any(b.name == name and b.version == version for b in lst):
                    lst.append(BinaryPackage(name=name, version=version))
    return result


# --------------------------------------------------------------------------- overview


class CveListItem(BaseModel):
    cve_id: str
    severity: str  # worst finding severity (distribution rating where available)
    cvss_score: float | None
    kev: bool
    kev_due_date: datetime | None
    kev_ransomware: bool
    summary: str | None
    published: datetime | None
    hosts: int
    findings: int
    fixable: int  # findings with a fix available
    packages: list[str]
    first_seen: datetime


@router.get("/vulns", response_model=list[CveListItem])
def list_vulns(
    session: SessionDep,
    response: Response,
    severity: str | None = Query(None, description="comma separated: critical,high,medium,low,negligible,unknown"),
    fixable: bool | None = Query(None, description="true: only with fix, false: only without"),
    kev: bool | None = Query(None, description="only CVEs known to be exploited (CISA KEV)"),
    q: str | None = Query(None, description="CVE id or package (substring)"),
    os_id: str | None = None,
    host_id: int | None = None,
    kind: str | None = Query(None, description="host | container"),
    offset: int = 0,
    limit: int = Query(100, ge=1, le=1000),
):
    """Affected CVEs, grouped. Sorted: exploited (KEV) first, then severity, then number of hosts."""
    kev_flag = func.max(case((Cve.kev, 1), else_=0))
    stmt = (
        select(
            VulnFinding.cve_id,
            func.min(SEVERITY_RANK).label("rank"),
            func.count(func.distinct(VulnFinding.host_id)).label("hosts"),
            func.count().label("findings"),
            func.sum(case((VulnFinding.fixed_version.is_not(None), 1), else_=0)).label("fixable"),
            func.min(VulnFinding.first_seen).label("first_seen"),
            kev_flag.label("kev"),
        )
        .join(Host, Host.id == VulnFinding.host_id)
        .outerjoin(Cve, Cve.id == VulnFinding.cve_id)
        .group_by(VulnFinding.cve_id)
    )
    stmt = _finding_filters(stmt, severity, fixable, kev, q, os_id, host_id, kind)
    total = session.exec(select(func.count()).select_from(stmt.subquery())).one()
    response.headers["X-Total-Count"] = str(total)
    rows = session.exec(
        stmt.order_by(kev_flag.desc(), func.min(SEVERITY_RANK), func.count(func.distinct(VulnFinding.host_id)).desc(),
                      VulnFinding.cve_id.desc())
        .offset(offset).limit(limit)
    ).all()
    ids = [r.cve_id for r in rows]
    cves = {c.id: c for c in session.exec(select(Cve).where(Cve.id.in_(ids))).all()} if ids else {}
    packages: dict[str, list[str]] = {}
    if ids:
        pkg_stmt = (select(VulnFinding.cve_id, VulnFinding.package).join(Host, Host.id == VulnFinding.host_id)
                    .where(VulnFinding.cve_id.in_(ids)).group_by(VulnFinding.cve_id, VulnFinding.package))
        pkg_stmt = _finding_filters(pkg_stmt, severity, fixable, None, None, os_id, host_id, kind)
        for cve_id, pkg in session.exec(pkg_stmt).all():
            packages.setdefault(cve_id, []).append(pkg)
    result = []
    for r in rows:
        c = cves.get(r.cve_id)
        result.append(CveListItem(
            cve_id=r.cve_id, severity=_severity_of(r.rank), cvss_score=c.cvss_score if c else None,
            kev=bool(c and c.kev), kev_due_date=c.kev_due_date if c else None,
            kev_ransomware=bool(c and c.kev_ransomware), summary=c.summary if c else None,
            published=c.published if c else None, hosts=r.hosts, findings=r.findings, fixable=r.fixable or 0,
            packages=sorted(packages.get(r.cve_id, [])), first_seen=r.first_seen,
        ))
    return result


class UncoveredHost(BaseModel):
    id: int
    name: str
    kind: str
    os: str | None


class VulnSummary(BaseModel):
    cves: dict[str, int]  # severity -> number of CVEs (worst rating among findings)
    cves_fixable: dict[str, int]  # severity -> CVEs with a fix for at least one finding
    total_cves: int
    total_findings: int
    hosts_affected: int
    hosts_covered: int
    kev_cves: int
    uncovered: list[UncoveredHost]


@router.get("/vulns/summary", response_model=VulnSummary)
def vuln_summary(session: SessionDep, kind: str | None = None):
    per_cve = (
        select(VulnFinding.cve_id, func.min(SEVERITY_RANK).label("rank"),
               func.max(case((VulnFinding.fixed_version.is_not(None), 1), else_=0)).label("fixable"))
        .join(Host, Host.id == VulnFinding.host_id).where(Host.is_active)
        .group_by(VulnFinding.cve_id)
    )
    if kind:
        per_cve = per_cve.where(Host.kind == kind)
    rows = session.exec(per_cve).all()
    cves = {s: 0 for s in Severity.ORDER}
    fixable = {s: 0 for s in Severity.ORDER}
    for r in rows:
        s = _severity_of(r.rank)
        cves[s] += 1
        fixable[s] += r.fixable or 0
    findings_stmt = select(func.count()).select_from(VulnFinding).join(Host, Host.id == VulnFinding.host_id) \
        .where(Host.is_active)
    hosts_stmt = select(func.count(func.distinct(VulnFinding.host_id))).join(Host, Host.id == VulnFinding.host_id) \
        .where(Host.is_active)
    if kind:
        findings_stmt = findings_stmt.where(Host.kind == kind)
        hosts_stmt = hosts_stmt.where(Host.kind == kind)
    kev = session.exec(
        select(func.count(func.distinct(VulnFinding.cve_id))).join(Cve, Cve.id == VulnFinding.cve_id)
        .join(Host, Host.id == VulnFinding.host_id).where(Host.is_active, Cve.kev)
    ).one()
    # hosts/containers whose OS has no data source (Fedora, Arch, Void …) or no packages at all
    uncovered, covered = [], 0
    for h in session.exec(select(Host).where(Host.is_active).order_by(Host.kind, Host.hostname)).all():
        if kind and h.kind != kind:
            continue
        if target_for(h.os_id, h.os_version_id) is not None:
            covered += 1
        elif h.os_id:  # containers without os-release (stopped, scratch images) are not listed
            uncovered.append(UncoveredHost(
                id=h.id, kind=h.kind, name=(h.container_name if h.kind == HostKind.CONTAINER else h.hostname) or "?",
                os=h.os_pretty_name or " ".join(filter(None, [h.os_id, h.os_version_id])) or None,
            ))
    return VulnSummary(
        cves=cves, cves_fixable=fixable, total_cves=len(rows), total_findings=session.exec(findings_stmt).one(),
        hosts_affected=session.exec(hosts_stmt).one(), hosts_covered=covered, kev_cves=kev, uncovered=uncovered,
    )


class HostVulnCounts(BaseModel):
    host_id: int
    worst: str
    total: int
    fixable: int
    by_severity: dict[str, int]


@router.get("/vulns/hosts", response_model=list[HostVulnCounts])
def vulns_per_host(session: SessionDep):
    """Finding counts per host/container (for host lists and the map)."""
    rows = session.exec(
        select(VulnFinding.host_id, VulnFinding.severity, func.count(),
               func.sum(case((VulnFinding.fixed_version.is_not(None), 1), else_=0)))
        .group_by(VulnFinding.host_id, VulnFinding.severity)
    ).all()
    by_host: dict[int, HostVulnCounts] = {}
    for host_id, severity, count, fix in rows:
        h = by_host.setdefault(host_id, HostVulnCounts(host_id=host_id, worst=Severity.UNKNOWN, total=0,
                                                         fixable=0, by_severity={}))
        h.by_severity[severity] = count
        h.total += count
        h.fixable += fix or 0
    for h in by_host.values():
        h.worst = min(h.by_severity, key=lambda s: Severity.RANK.get(s, 99))
    return list(by_host.values())


# --------------------------------------------------------------------------- per host


class HostFinding(BaseModel):
    cve_id: str
    package: str  # name used for matching: source package for dpkg/apk
    binaries: list[BinaryPackage] = []
    manager: str
    installed_version: str
    fixed_version: str | None
    severity: str
    kev: bool
    cvss_score: float | None
    summary: str | None
    first_seen: datetime


@router.get("/hosts/{host_id}/vulns", response_model=list[HostFinding])
def host_vulns(
    host_id: int,
    session: SessionDep,
    response: Response,
    name: str | None = Query(None, description="CVE id or package (substring)"),
    severity: str | None = None,
    fixable: bool | None = None,
    offset: int = 0,
    limit: int = Query(200, ge=1, le=5000),
):
    if session.get(Host, host_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Host not found")
    stmt = (select(VulnFinding, Cve).outerjoin(Cve, Cve.id == VulnFinding.cve_id)
            .where(VulnFinding.host_id == host_id))
    if sev := _parse_severities(severity):
        stmt = stmt.where(VulnFinding.severity.in_(sev))
    if fixable is not None:
        stmt = stmt.where(VulnFinding.fixed_version.is_not(None) if fixable else VulnFinding.fixed_version.is_(None))
    if name:
        stmt = stmt.where(or_(contains_ci(VulnFinding.cve_id, name), contains_ci(VulnFinding.package, name)))
    total = session.exec(select(func.count()).select_from(stmt.subquery())).one()
    response.headers["X-Total-Count"] = str(total)
    rows = session.exec(
        stmt.order_by(case((Cve.kev, 0), else_=1), SEVERITY_RANK, VulnFinding.fixed_version.is_(None),
                      VulnFinding.cve_id.desc()).offset(offset).limit(limit)
    ).all()
    binaries = binaries_for(session, [(f.host_id, f.package, f.manager) for f, _c in rows])
    return [HostFinding(
        cve_id=f.cve_id, package=f.package, binaries=binaries.get((f.host_id, f.package), []),
        manager=f.manager, installed_version=f.installed_version,
        fixed_version=f.fixed_version, severity=f.severity, kev=bool(c and c.kev),
        cvss_score=c.cvss_score if c else None, summary=c.summary if c else None, first_seen=f.first_seen,
    ) for f, c in rows]


# --------------------------------------------------------------------------- one CVE


class Advisory(BaseModel):
    id: str
    source: str
    url: str
    severity: str
    summary: str | None
    published: datetime | None


class AffectedHost(BaseModel):
    host_id: int
    kind: str
    name: str
    parent_name: str | None
    os: str | None
    package: str
    binaries: list[BinaryPackage] = []
    installed_version: str
    fixed_version: str | None
    severity: str
    first_seen: datetime


class CveDetail(BaseModel):
    id: str
    summary: str | None
    details: str | None
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    published: datetime | None
    kev: bool
    kev_added: datetime | None
    kev_due_date: datetime | None
    kev_ransomware: bool
    kev_name: str | None
    advisories: list[Advisory]
    links: dict[str, str]
    hosts: list[AffectedHost]


OSV_SOURCE_LABEL = {"Debian": "Debian", "Ubuntu": "Ubuntu", "Alpine": "Alpine", "AlmaLinux": "AlmaLinux",
                    "Rocky Linux": "Rocky Linux", "Red Hat": "Red Hat"}


@router.get("/vulns/{cve_id}", response_model=CveDetail)
def get_vuln(cve_id: str, session: SessionDep):
    cve_id = cve_id.upper()
    if not CVE_ID_RE.match(cve_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Keine gültige CVE-ID")
    cve = session.get(Cve, cve_id)
    records = session.exec(
        select(VulnRecord).join(VulnRecordCve, VulnRecordCve.record_id == VulnRecord.id)
        .where(VulnRecordCve.cve_id == cve_id).order_by(VulnRecord.ecosystem_base, VulnRecord.id)
    ).all()
    parent = Host.__table__.alias("parent")
    rows = session.exec(
        select(VulnFinding, Host, parent.c.hostname).join(Host, Host.id == VulnFinding.host_id)
        .outerjoin(parent, parent.c.id == Host.parent_id)
        .where(VulnFinding.cve_id == cve_id, Host.is_active)
        .order_by(SEVERITY_RANK, Host.hostname, Host.container_name)
    ).all()
    if cve is None and not records and not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{cve_id} ist in den geladenen Daten nicht bekannt")
    binaries = binaries_for(session, [(f.host_id, f.package, f.manager) for f, _h, _p in rows])
    links = {
        "NVD": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "OSV": f"https://osv.dev/vulnerability/{cve_id}",
    }
    bases = {r.ecosystem_base for r in records}
    if "Debian" in bases:
        links["Debian"] = f"https://security-tracker.debian.org/tracker/{cve_id}"
    if "Ubuntu" in bases:
        links["Ubuntu"] = f"https://ubuntu.com/security/{cve_id}"
    if bases & {"Red Hat", "AlmaLinux", "Rocky Linux"}:
        links["Red Hat"] = f"https://access.redhat.com/security/cve/{cve_id}"
    if "Alpine" in bases:
        links["Alpine"] = f"https://security.alpinelinux.org/vuln/{cve_id}"
    return CveDetail(
        id=cve_id, summary=cve.summary if cve else None, details=cve.details if cve else None,
        severity=cve.severity if cve else Severity.UNKNOWN, cvss_score=cve.cvss_score if cve else None,
        cvss_vector=cve.cvss_vector if cve else None, published=cve.published if cve else None,
        kev=bool(cve and cve.kev), kev_added=cve.kev_added if cve else None,
        kev_due_date=cve.kev_due_date if cve else None, kev_ransomware=bool(cve and cve.kev_ransomware),
        kev_name=cve.kev_name if cve else None,
        advisories=[Advisory(id=r.id, source=OSV_SOURCE_LABEL.get(r.ecosystem_base, r.ecosystem_base),
                             url=r.url or f"https://osv.dev/vulnerability/{r.id}", severity=r.severity,
                             summary=r.summary, published=r.published) for r in records],
        links=links,
        hosts=[AffectedHost(
            host_id=h.id, kind=h.kind, name=(h.container_name if h.kind == HostKind.CONTAINER else h.hostname) or "?",
            parent_name=parent_name, os=h.os_pretty_name, package=f.package,
            binaries=binaries.get((f.host_id, f.package), []), installed_version=f.installed_version,
            fixed_version=f.fixed_version, severity=f.severity, first_seen=f.first_seen,
        ) for f, h, parent_name in rows],
    )


# --------------------------------------------------------------------------- feeds, sync, worker


class FeedInfo(BaseModel):
    name: str
    last_sync_at: datetime | None
    last_full_sync_at: datetime | None
    record_count: int
    last_error: str | None
    releases: list[str]


class JobInfo(BaseModel):
    id: int
    kind: str
    status: str
    payload: dict
    progress: str | None
    attempts: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    last_error: str | None


class WorkerInfo(BaseModel):
    id: str
    hostname: str
    pid: int
    started_at: datetime
    last_heartbeat: datetime
    current_job_id: int | None


class FeedStatus(BaseModel):
    feeds: list[FeedInfo]
    jobs: list[JobInfo]  # queued/running CVE sync jobs and recent failures
    pending_matches: int
    workers: list[WorkerInfo]
    sync_interval_hours: int


def job_info(job: Job) -> JobInfo:
    try:
        payload = json.loads(job.payload or "{}")
    except ValueError:
        payload = {}
    return JobInfo(id=job.id, kind=job.kind, status=job.status, payload=payload, progress=job.progress,
                   attempts=job.attempts, created_at=job.created_at, started_at=job.started_at,
                   finished_at=job.finished_at, last_error=job.last_error)


def feed_status(session: Session) -> FeedStatus:
    from ..config import get_settings

    feeds = [FeedInfo(name=f.name, last_sync_at=f.last_sync_at, last_full_sync_at=f.last_full_sync_at,
                      record_count=f.record_count, last_error=f.last_error,
                      releases=json.loads(f.ecosystems or "[]"))
             for f in session.exec(select(FeedState).order_by(FeedState.name)).all()]
    sync_kinds = ("cve.sync", "cve.sync_ecosystem", "cve.kev")
    active = session.exec(
        select(Job).where(Job.kind.in_(sync_kinds), Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))
        .order_by(Job.id)
    ).all()
    failed = session.exec(
        select(Job).where(Job.kind.in_(sync_kinds), Job.status == JobStatus.FAILED)
        .order_by(Job.finished_at.desc()).limit(5)
    ).all()
    pending = session.exec(
        select(func.count()).select_from(Job)
        .where(Job.kind == "cve.match_host", Job.status.in_([JobStatus.QUEUED, JobStatus.RUNNING]))
    ).one()
    return FeedStatus(
        feeds=feeds, jobs=[job_info(j) for j in [*active, *failed]], pending_matches=pending,
        workers=[WorkerInfo.model_validate(w, from_attributes=True) for w in queue.alive_workers(session)],
        sync_interval_hours=get_settings().cve_sync_hours,
    )


@router.get("/vulns-feeds", response_model=FeedStatus)
def get_feeds(session: SessionDep):
    """State of the data sources, running sync jobs and live workers."""
    return feed_status(session)


class SyncRequest(BaseModel):
    full: bool = False


@router.post("/vulns-feeds/sync", response_model=JobInfo, status_code=status.HTTP_202_ACCEPTED,
             dependencies=[Depends(require_admin)])
def start_sync(body: SyncRequest, session: SessionDep):
    """Queue a CVE data sync (runs in lighthouse-worker)."""
    job = queue.enqueue(session, "cve.sync", {"full": True} if body.full else {}, dedup_key="cve.sync", priority=40)
    session.commit()
    session.refresh(job)
    return job_info(job)

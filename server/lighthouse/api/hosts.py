"""Read/admin API for single hosts."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func
from sqlmodel import SQLModel, delete, select

from ..models import (
    ChangeEvent,
    CronJob,
    Host,
    HostKind,
    HostSetting,
    IpAddress,
    NetworkInterface,
    Package,
    Port,
    Scan,
    Service,
    VulnFinding,
    as_utc,
)
from ..schemas.api import HostDetail, HostRead, StateAt
from ..security import SessionDep, require_admin, require_user
from .filters import contains_ci

router = APIRouter(prefix="/api/v1/hosts", tags=["hosts"], dependencies=[Depends(require_user)])

CHILD_TABLES: dict[str, tuple[type[SQLModel], tuple]] = {
    # path -> (model, default ordering)
    "packages": (Package, (Package.name, Package.arch)),
    "services": (Service, (Service.name,)),
    "cronjobs": (CronJob, (CronJob.source, CronJob.id)),
    "settings": (HostSetting, (HostSetting.key,)),
    "interfaces": (NetworkInterface, (NetworkInterface.name,)),
    "addresses": (IpAddress, (IpAddress.interface_name, IpAddress.address)),
    "ports": (Port, (Port.protocol, Port.port, Port.bind_address)),
}


def _get_host(session, host_id: int) -> Host:
    host = session.get(Host, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Host not found")
    return host


@router.get("", response_model=list[HostRead])
def list_hosts(
    session: SessionDep,
    kind: str | None = Query(None, description="host | container"),
    os_id: str | None = None,
    os_version_id: str | None = None,
    include_inactive: bool = Query(False, description="also list removed containers"),
    parent_id: int | None = None,
    q: str | None = Query(None, description="substring of hostname, FQDN, container name or image"),
    offset: int = 0,
    limit: int = Query(200, le=1000),
):
    stmt = select(Host)
    if kind:
        stmt = stmt.where(Host.kind == kind)
    if os_id:
        stmt = stmt.where(Host.os_id == os_id)
    if os_version_id:
        stmt = stmt.where(Host.os_version_id == os_version_id)
    if not include_inactive:
        stmt = stmt.where(Host.is_active == True)  # noqa: E712
    if parent_id is not None:
        stmt = stmt.where(Host.parent_id == parent_id)
    if q:
        stmt = stmt.where(
            contains_ci(Host.hostname, q) | contains_ci(Host.fqdn, q)
            | contains_ci(Host.container_name, q) | contains_ci(Host.image, q)
        )
    stmt = stmt.order_by(Host.kind.desc(), Host.hostname, Host.container_name).offset(offset).limit(limit)
    return session.exec(stmt).all()


@router.get("/{host_id}", response_model=HostDetail)
def get_host(host_id: int, session: SessionDep):
    host = _get_host(session, host_id)
    containers = session.exec(
        select(Host).where(Host.parent_id == host_id).order_by(Host.is_active.desc(), Host.container_name)
    ).all()
    counts = {
        name: session.exec(select(func.count()).select_from(model).where(model.host_id == host_id)).one()
        for name, (model, _) in CHILD_TABLES.items()
    }
    detail = HostDetail.model_validate(host)
    detail.containers = [HostRead.model_validate(c) for c in containers]
    detail.vulns = dict(session.exec(
        select(VulnFinding.severity, func.count()).where(VulnFinding.host_id == host_id).group_by(VulnFinding.severity)
    ).all())
    counts["vulns"] = sum(detail.vulns.values())
    detail.counts = counts
    return detail


def _child_endpoint(model: type[SQLModel], order: tuple):
    def endpoint(
        host_id: int,
        session: SessionDep,
        response: Response,
        name: str | None = Query(None, description="filter by name/key (substring)"),
        offset: int = 0,
        limit: int = Query(500, ge=1, le=20000, description="page size; total count is in X-Total-Count"),
    ):
        _get_host(session, host_id)
        stmt = select(model).where(model.host_id == host_id)
        name_col = getattr(model, "name", None) or getattr(model, "key", None)
        if name and name_col is not None:
            stmt = stmt.where(name_col.like(f"%{name}%"))
        total = session.exec(select(func.count()).select_from(stmt.subquery())).one()
        response.headers["X-Total-Count"] = str(total)
        return session.exec(stmt.order_by(*order).offset(offset).limit(limit)).all()

    return endpoint


for _path, (_model, _order) in CHILD_TABLES.items():
    router.add_api_route(
        f"/{{host_id}}/{_path}",
        _child_endpoint(_model, _order),
        methods=["GET"],
        response_model=list[_model],
        name=f"host_{_path}",
        summary=f"Current {_path} of a host or container",
    )


@router.get("/{host_id}/scans", response_model=list[Scan])
def list_scans(host_id: int, session: SessionDep, limit: int = Query(50, le=1000)):
    _get_host(session, host_id)
    return session.exec(
        select(Scan).where(Scan.host_id == host_id).order_by(Scan.received_at.desc(), Scan.id.desc()).limit(limit)
    ).all()


@router.get("/{host_id}/history", response_model=list[ChangeEvent])
def history(
    host_id: int,
    session: SessionDep,
    entity_type: str | None = Query(None, description="host, container, package, service, cronjob, setting, ..."),
    entity_key: str | None = Query(None, description="exact key, e.g. dpkg:openssl:amd64"),
    q: str | None = Query(None, description="substring of entity_key"),
    since: datetime | None = None,
    until: datetime | None = None,
    offset: int = 0,
    limit: int = Query(500, le=5000),
):
    """Change history, newest first. A value is valid from its event until the next event of the same key."""
    _get_host(session, host_id)
    stmt = select(ChangeEvent).where(ChangeEvent.host_id == host_id)
    if entity_type:
        stmt = stmt.where(ChangeEvent.entity_type == entity_type)
    if entity_key:
        stmt = stmt.where(ChangeEvent.entity_key == entity_key)
    if q:
        stmt = stmt.where(ChangeEvent.entity_key.like(f"%{q}%"))
    if since:
        stmt = stmt.where(ChangeEvent.recorded_at >= as_utc(since))
    if until:
        stmt = stmt.where(ChangeEvent.recorded_at <= as_utc(until))
    stmt = stmt.order_by(ChangeEvent.recorded_at.desc(), ChangeEvent.id.desc()).offset(offset).limit(limit)
    return session.exec(stmt).all()


@router.get("/{host_id}/history/state", response_model=StateAt)
def state_at(host_id: int, entity_type: str, entity_key: str, at: datetime, session: SessionDep):
    """Which value did an entity have at time ``at``? (latest event with recorded_at <= at)"""
    _get_host(session, host_id)
    at = as_utc(at)
    event = session.exec(
        select(ChangeEvent)
        .where(
            ChangeEvent.host_id == host_id,
            ChangeEvent.entity_type == entity_type,
            ChangeEvent.entity_key == entity_key,
            ChangeEvent.recorded_at <= at,
        )
        .order_by(ChangeEvent.recorded_at.desc(), ChangeEvent.id.desc())
        .limit(1)
    ).first()
    present = event is not None and event.action != "removed"
    return StateAt(
        host_id=host_id, entity_type=entity_type, entity_key=entity_key, at=at,
        present=present, value=event.new_value if present else None,
        since=event.recorded_at if event else None,
    )


@router.post("/{host_id}/revoke-token", response_model=HostRead, dependencies=[Depends(require_admin)])
def revoke_token(host_id: int, session: SessionDep):
    """Revoke the agent token. The agent can then re-register with the enrollment key."""
    host = _get_host(session, host_id)
    if host.kind != HostKind.HOST:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Containers have no token")
    host.token_revoked = True
    session.commit()
    session.refresh(host)
    return host


@router.delete("/{host_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_host(host_id: int, session: SessionDep):
    """Delete a host incl. containers, inventory and history (DB cascades)."""
    _get_host(session, host_id)
    session.exec(delete(Host).where(Host.id == host_id))
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

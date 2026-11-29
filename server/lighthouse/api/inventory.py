"""Cross-host queries: where is which package/service/port, subnets."""

from functools import cmp_to_key

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlmodel import select

from ..models import Host, IpAddress, Package, Port, Service, Subnet
from ..schemas.api import HostRead, PackageLocation, PortLocation, ServiceLocation, SubnetUpdate
from ..security import SessionDep, require_admin, require_user
from ..services.versions import VersionSpec
from ..services.versions import compare as compare_versions

router = APIRouter(prefix="/api/v1", tags=["inventory"], dependencies=[Depends(require_user)])


def _active(stmt, include_inactive: bool):
    return stmt if include_inactive else stmt.where(Host.is_active == True)  # noqa: E712


VERSION_HELP = (
    "exact version, or a range per package manager: `<3.0.15`, `>=1.24,<1.26.3`, `!=2.0`. "
    "Epoch and Debian revision/RPM release are only compared if the filter contains them."
)


def _parse_spec(param: str, value: str | None) -> VersionSpec | None:
    try:
        return VersionSpec.parse(value) if value else None
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{param}: {e}") from None


def _cmp_locations(x: tuple[Package, Host], y: tuple[Package, Host]) -> int:
    (pa, ha), (pb, hb) = x, y
    ka, kb = (pa.name, pa.manager), (pb.name, pb.manager)
    if ka != kb:
        return -1 if ka < kb else 1
    c = compare_versions(pa.manager, pa.version, pb.version)
    if c:
        return c
    ka, kb = (ha.hostname or "", ha.container_name or ""), (hb.hostname or "", hb.container_name or "")
    return (ka > kb) - (ka < kb)


@router.get("/packages", response_model=list[PackageLocation])
def find_packages(
    session: SessionDep,
    name: str | None = Query(None, description="exact package name"),
    source_name: str | None = Query(None, description="exact source package name"),
    like: str | None = Query(None, description="substring of the package name"),
    version: str | None = Query(None, description=VERSION_HELP),
    source_version: str | None = Query(None, description="like `version`, for the source package version"),
    os_id: str | None = None,
    include_inactive: bool = False,
    limit: int = Query(5000, le=50000),
):
    """On which hosts/containers is a package installed, in which version (sorted by version)."""
    if not (name or source_name or like):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "name, source_name or like is required")
    version_spec = _parse_spec("version", version)
    source_spec = _parse_spec("source_version", source_version)

    stmt = select(Package, Host).join(Host, Host.id == Package.host_id)
    if name:
        stmt = stmt.where(Package.name == name)
    if source_name:
        stmt = stmt.where(Package.source_name == source_name)
    if like:
        stmt = stmt.where(Package.name.like(f"%{like}%"))
    if version and version_spec is None:
        stmt = stmt.where(Package.version == version)
    if source_version and source_spec is None:
        stmt = stmt.where(Package.source_version == source_version)
    if os_id:
        stmt = stmt.where(Host.os_id == os_id)
    stmt = _active(stmt, include_inactive).order_by(Package.name, Package.version, Host.hostname)
    if not (version_spec or source_spec):
        stmt = stmt.limit(limit)  # ranges are compared in Python, so the limit applies afterwards

    rows = [
        (p, h) for p, h in session.exec(stmt)
        if (version_spec is None or version_spec.matches(p.manager, p.version))
        and (source_spec is None or source_spec.matches(p.manager, p.source_version))
    ]
    rows.sort(key=cmp_to_key(_cmp_locations))
    return [
        PackageLocation(
            host_id=h.id, hostname=h.hostname, kind=h.kind, parent_id=h.parent_id,
            container_name=h.container_name, os_id=h.os_id, os_version_id=h.os_version_id,
            manager=p.manager, name=p.name, version=p.version, arch=p.arch,
            source_name=p.source_name, source_version=p.source_version,
        )
        for p, h in rows[:limit]
    ]


@router.get("/packages/versions")
def package_versions(session: SessionDep, name: str, include_inactive: bool = False):
    """Version distribution of one package across all hosts: [{version, count}]."""
    stmt = (
        select(Package.version, func.count())
        .join(Host, Host.id == Package.host_id)
        .where(Package.name == name)
        .group_by(Package.version)
        .order_by(func.count().desc())
    )
    return [{"version": v, "count": c} for v, c in session.exec(_active(stmt, include_inactive))]


@router.get("/services", response_model=list[ServiceLocation])
def find_services(
    session: SessionDep,
    name: str = Query(..., description="substring of the unit name, e.g. nginx"),
    active_state: str | None = None,
    include_inactive: bool = False,
    limit: int = Query(5000, le=50000),
):
    stmt = select(Service, Host).join(Host, Host.id == Service.host_id).where(Service.name.like(f"%{name}%"))
    if active_state:
        stmt = stmt.where(Service.active_state == active_state)
    stmt = _active(stmt, include_inactive).order_by(Service.name, Host.hostname).limit(limit)
    return [
        ServiceLocation(
            host_id=h.id, hostname=h.hostname, kind=h.kind, container_name=h.container_name,
            name=s.name, active_state=s.active_state, unit_file_state=s.unit_file_state,
            package_name=s.package_name,
        )
        for s, h in session.exec(stmt)
    ]


@router.get("/ports", response_model=list[PortLocation])
def find_ports(
    session: SessionDep,
    port: int | None = None,
    process: str | None = Query(None, description="substring of process name"),
    include_inactive: bool = False,
    limit: int = Query(5000, le=50000),
):
    stmt = select(Port, Host).join(Host, Host.id == Port.host_id)
    if port is not None:
        stmt = stmt.where((Port.port == port) | (Port.published_port == port))
    if process:
        stmt = stmt.where(Port.process_name.like(f"%{process}%"))
    stmt = _active(stmt, include_inactive).order_by(Port.port, Host.hostname).limit(limit)
    return [
        PortLocation(
            host_id=h.id, hostname=h.hostname, kind=h.kind, container_name=h.container_name,
            protocol=p.protocol, bind_address=p.bind_address, port=p.port, process_name=p.process_name,
            published_address=p.published_address, published_port=p.published_port,
        )
        for p, h in session.exec(stmt)
    ]


@router.get("/subnets")
def list_subnets(session: SessionDep):
    """All known subnets with the number of active addresses in them."""
    counts = dict(session.exec(
        select(IpAddress.subnet_id, func.count())
        .join(Host, Host.id == IpAddress.host_id)
        .where(Host.is_active == True)  # noqa: E712
        .group_by(IpAddress.subnet_id)
    ).all())
    return [
        {**s.model_dump(), "address_count": counts.get(s.id, 0)}
        for s in session.exec(select(Subnet).order_by(Subnet.family, Subnet.cidr))
    ]


@router.patch("/subnets/{subnet_id}", response_model=Subnet, dependencies=[Depends(require_admin)])
def update_subnet(subnet_id: int, body: SubnetUpdate, session: SessionDep):
    subnet = session.get(Subnet, subnet_id)
    if subnet is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Subnet not found")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(subnet, k, v)
    session.commit()
    session.refresh(subnet)
    return subnet


@router.get("/subnets/{subnet_id}/hosts")
def subnet_hosts(subnet_id: int, session: SessionDep, include_inactive: bool = False):
    if session.get(Subnet, subnet_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Subnet not found")
    stmt = select(IpAddress, Host).join(Host, Host.id == IpAddress.host_id).where(IpAddress.subnet_id == subnet_id)
    stmt = _active(stmt, include_inactive).order_by(IpAddress.address)
    return [
        {"address": a.address, "interface": a.interface_name, "host": HostRead.model_validate(h)}
        for a, h in session.exec(stmt)
    ]

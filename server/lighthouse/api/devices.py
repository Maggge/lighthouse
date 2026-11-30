"""Network scan: settings per host and the devices found."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlmodel import select

from ..models import (
    DiscoveredDevice, Host, HostKind, IpAddress, NetworkInterface, NetworkScanConfig, Subnet, as_utc, utcnow,
)
from ..security import AdminUser, SessionDep, require_admin, require_user
from ..services import netscan
from .overview import LOCAL_BRIDGE

router = APIRouter(prefix="/api/v1", tags=["network scan"], dependencies=[Depends(require_user)])


# --------------------------------------------------------------------------- settings per host


class ScanSettings(BaseModel):
    enabled: bool = False
    subnets: list[str] = Field(default_factory=list, description="empty = the host's own networks")
    ports: list[int] = Field(default_factory=list, description="empty = the agent's list of common ports")


class SuggestedSubnet(BaseModel):
    cidr: str
    interface: str | None
    too_large: bool


class ScanSettingsRead(ScanSettings):
    host_id: int
    updated_at: datetime | None
    updated_by: str | None
    last_run_at: datetime | None
    last_duration_ms: int | None
    last_summary: dict | None
    suggested: list[SuggestedSubnet]  # networks the agent would scan automatically


def _host(session, host_id: int) -> Host:
    host = session.get(Host, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Host nicht gefunden")
    return host


def _read(session, host: Host) -> ScanSettingsRead:
    cfg = session.get(NetworkScanConfig, host.id)
    rows = session.exec(
        select(IpAddress.address, IpAddress.prefix_len, IpAddress.interface_name, NetworkInterface.kind)
        .outerjoin(NetworkInterface, NetworkInterface.id == IpAddress.interface_id)
        .where(IpAddress.host_id == host.id, IpAddress.family == 4)
    ).all()
    suggested, seen = [], set()
    for address, prefix, iface, kind in rows:
        if kind in ("loopback", "container-network") or (iface and LOCAL_BRIDGE.match(iface)):
            continue
        net = ipaddress.ip_interface(f"{address}/{prefix}").network
        if net.is_loopback or str(net) in seen:
            continue
        seen.add(str(net))
        suggested.append(SuggestedSubnet(cidr=str(net), interface=iface, too_large=net.prefixlen < netscan.MIN_PREFIX))
    return ScanSettingsRead(
        host_id=host.id, enabled=bool(cfg and cfg.enabled),
        subnets=json.loads(cfg.subnets) if cfg else [], ports=json.loads(cfg.ports) if cfg else [],
        updated_at=cfg.updated_at if cfg else None, updated_by=cfg.updated_by if cfg else None,
        last_run_at=cfg.last_run_at if cfg else None, last_duration_ms=cfg.last_duration_ms if cfg else None,
        last_summary=json.loads(cfg.last_summary) if cfg and cfg.last_summary else None, suggested=suggested,
    )


@router.get("/hosts/{host_id}/network-scan", response_model=ScanSettingsRead)
def get_scan_settings(host_id: int, session: SessionDep):
    return _read(session, _host(session, host_id))


@router.put("/hosts/{host_id}/network-scan", response_model=ScanSettingsRead, dependencies=[Depends(require_admin)])
def put_scan_settings(host_id: int, body: ScanSettings, session: SessionDep, user: AdminUser):
    """Takes effect at the agent's next run (daily, or `systemctl start lighthouse-agent`)."""
    host = _host(session, host_id)
    if host.kind != HostKind.HOST:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Nur Hosts mit Agent können scannen, keine Container")
    try:
        subnets = netscan.validate_subnets(body.subnets)
        ports = netscan.validate_ports(body.ports)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    cfg = session.get(NetworkScanConfig, host.id) or NetworkScanConfig(host_id=host.id)
    cfg.enabled, cfg.subnets, cfg.ports = body.enabled, json.dumps(subnets), json.dumps(ports)
    cfg.updated_at, cfg.updated_by = utcnow(), user.username
    session.add(cfg)
    session.commit()
    return _read(session, host)


# --------------------------------------------------------------------------- devices


class DeviceRead(BaseModel):
    id: int
    address: str
    subnet_id: int
    subnet: str
    mac: str | None
    hostname: str | None
    label: str | None
    ignored: bool
    ports: list[int]
    found_by: list[str]
    first_seen: datetime
    last_seen: datetime
    stale: bool
    seen_by_host_id: int | None
    seen_by: str | None
    known_host_id: int | None  # inventoried host with this address (then it is not "unknown")


class DeviceUpdate(BaseModel):
    label: str | None = Field(default=None, max_length=255)
    ignored: bool | None = None


def device_rows(session, *, unknown_only: bool, include_ignored: bool, include_stale: bool,
                subnet_id: int | None = None, q: str | None = None, ids: list[int] | None = None):
    stmt = select(DiscoveredDevice, Subnet.cidr, Host.hostname).join(Subnet, Subnet.id == DiscoveredDevice.subnet_id) \
        .outerjoin(Host, Host.id == DiscoveredDevice.seen_by_host_id)
    if not include_ignored:
        stmt = stmt.where(DiscoveredDevice.ignored == False)  # noqa: E712
    stale = netscan.stale_before()
    if not include_stale:
        stmt = stmt.where(DiscoveredDevice.last_seen >= stale)
    if subnet_id is not None:
        stmt = stmt.where(DiscoveredDevice.subnet_id == subnet_id)
    if ids is not None:
        stmt = stmt.where(DiscoveredDevice.id.in_(ids))
    if q:
        ql = q.strip().lower()
        stmt = stmt.where(DiscoveredDevice.address.like(f"{q.strip()}%")
                          | DiscoveredDevice.hostname.ilike(f"%{ql}%") | DiscoveredDevice.label.ilike(f"%{ql}%")
                          | DiscoveredDevice.mac.ilike(f"%{ql}%"))
    known = dict(session.exec(
        select(IpAddress.address, IpAddress.host_id).join(Host, Host.id == IpAddress.host_id).where(Host.is_active)
    ).all())
    result = []
    for dev, cidr, seen_by in session.exec(stmt).all():
        known_id = known.get(dev.address)
        if unknown_only and known_id is not None:
            continue
        result.append(DeviceRead(
            id=dev.id, address=dev.address, subnet_id=dev.subnet_id, subnet=cidr, mac=dev.mac,
            hostname=dev.hostname, label=dev.label, ignored=dev.ignored, ports=json.loads(dev.ports or "[]"),
            found_by=(dev.found_by or "").split(",") if dev.found_by else [], first_seen=dev.first_seen,
            last_seen=dev.last_seen, stale=as_utc(dev.last_seen) < stale,
            seen_by_host_id=dev.seen_by_host_id, seen_by=seen_by, known_host_id=known_id,
        ))
    result.sort(key=lambda d: (d.subnet, ipaddress.ip_address(d.address)))
    return result


@router.get("/devices", response_model=list[DeviceRead])
def list_devices(
    session: SessionDep,
    unknown_only: bool = Query(True, description="only devices whose address belongs to no inventoried host"),
    include_ignored: bool = False,
    include_stale: bool = Query(False, description="also devices not seen for LIGHTHOUSE_NETWORK_STALE_DAYS"),
    subnet_id: int | None = None,
    q: str | None = Query(None, description="address prefix, DNS name, label or MAC"),
):
    """Devices found by network scans."""
    return device_rows(session, unknown_only=unknown_only, include_ignored=include_ignored,
                       include_stale=include_stale, subnet_id=subnet_id, q=q)


def _device(session, device_id: int) -> DiscoveredDevice:
    dev = session.get(DiscoveredDevice, device_id)
    if dev is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Gerät nicht gefunden")
    return dev


@router.patch("/devices/{device_id}", response_model=DeviceRead, dependencies=[Depends(require_admin)])
def update_device(device_id: int, body: DeviceUpdate, session: SessionDep):
    """Name a device ("Drucker 2. OG") or hide it from the map."""
    dev = _device(session, device_id)
    changes = body.model_dump(exclude_unset=True)
    if "label" in changes:
        dev.label = (changes["label"] or "").strip() or None
    if changes.get("ignored") is not None:
        dev.ignored = changes["ignored"]
    session.add(dev)
    session.commit()
    return device_rows(session, unknown_only=False, include_ignored=True, include_stale=True, ids=[dev.id])[0]


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_device(device_id: int, session: SessionDep):
    """Forget a device (it comes back if a scan finds it again)."""
    session.delete(_device(session, device_id))
    session.commit()

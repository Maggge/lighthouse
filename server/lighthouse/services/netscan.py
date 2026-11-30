"""Network scan results: devices found by agents with the (optional) network scan enabled."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta

from sqlmodel import Session, select

from ..config import get_settings
from ..models import DiscoveredDevice, Host, IpAddress, NetworkScanConfig, utcnow
from ..schemas.report import NetworkScanIn
from .ingest import get_or_create_subnet

MIN_PREFIX = 22  # same limit as the agent: at most 1024 addresses per network
MAX_PORTS = 1000


def known_addresses(session: Session) -> set[str]:
    """Addresses of inventoried (active) hosts and containers: devices with these are not unknown."""
    return set(session.exec(
        select(IpAddress.address).join(Host, Host.id == IpAddress.host_id).where(Host.is_active)
    ).all())


def stale_before() -> datetime:
    return utcnow() - timedelta(days=get_settings().network_stale_days)


def store_network_scan(session: Session, host: Host, scan: NetworkScanIn, now: datetime) -> dict:
    """Upsert the devices of a scan. Devices not found this time keep their last_seen (they
    disappear from the map after LIGHTHOUSE_NETWORK_STALE_DAYS)."""
    networks: list[tuple[ipaddress.IPv4Network, int]] = []
    for s in scan.subnets:
        try:
            net = ipaddress.ip_network(s.cidr, strict=False)
        except ValueError:
            continue
        networks.append((net, get_or_create_subnet(session, net)))
    subnet_ids = [sid for _, sid in networks]
    existing = {
        (d.subnet_id, d.address): d
        for d in session.exec(select(DiscoveredDevice).where(DiscoveredDevice.subnet_id.in_(subnet_ids))).all()
    } if subnet_ids else {}

    known = known_addresses(session)
    devices = unknown = 0
    for h in scan.hosts:
        try:
            addr = ipaddress.ip_address(h.address)
        except ValueError:
            continue
        sid = next((sid for net, sid in networks if addr in net), None)
        if sid is None:
            continue
        dev = existing.get((sid, str(addr)))
        if dev is None:
            dev = DiscoveredDevice(subnet_id=sid, address=str(addr), first_seen=now)
            existing[(sid, str(addr))] = dev
        dev.mac = (h.mac or dev.mac or "")[:32] or None
        dev.hostname = (h.hostname or dev.hostname or "")[:255] or None
        dev.ports = json.dumps(sorted({p for p in h.ports if 0 < p < 65536}))
        dev.found_by = ",".join(sorted(set(h.found_by)))[:64] or None
        dev.last_seen = now
        dev.seen_by_host_id = host.id
        session.add(dev)
        devices += 1
        unknown += str(addr) not in known

    cfg = session.get(NetworkScanConfig, host.id) or NetworkScanConfig(host_id=host.id)
    cfg.last_run_at = now
    cfg.last_duration_ms = scan.duration_ms
    summary = {
        "subnets": [s.cidr for s in scan.subnets], "skipped": scan.skipped, "devices": devices,
        "unknown": unknown, "addresses_scanned": scan.addresses_scanned, "ports_scanned": scan.ports_scanned,
    }
    cfg.last_summary = json.dumps(summary)
    session.add(cfg)
    return summary


def validate_subnets(values: list[str]) -> list[str]:
    """Normalized CIDRs; raises ValueError with a German message."""
    result = []
    for value in values:
        value = value.strip()
        if not value:
            continue
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"„{value}“ ist kein gültiges Netz (z. B. 192.168.1.0/24)") from exc
        if net.version != 4:
            raise ValueError(f"{net}: nur IPv4-Netze werden gescannt")
        if net.prefixlen < MIN_PREFIX:
            raise ValueError(f"{net} ist zu groß: höchstens /{MIN_PREFIX} (1024 Adressen) pro Netz")
        if str(net) not in result:
            result.append(str(net))
    return result


def validate_ports(values: list[int]) -> list[int]:
    ports = sorted({int(p) for p in values})
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("Ports müssen zwischen 1 und 65535 liegen")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"Höchstens {MAX_PORTS} Ports")
    return ports

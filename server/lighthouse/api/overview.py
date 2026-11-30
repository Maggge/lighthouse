"""Endpoints for the web interface: node map, global search, OS overview, summary."""

import re
from collections import defaultdict

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, distinct, func
from sqlmodel import select

from ..models import Cve, Host, HostKind, IpAddress, NetworkInterface, Package, Port, Scan, Service, Subnet, VulnFinding
from ..schemas.api import HostRead
from ..security import SessionDep, require_user
from .filters import contains_ci

router = APIRouter(prefix="/api/v1", tags=["overview"], dependencies=[Depends(require_user)])

# Bridges whose subnets only exist on one host (Docker/Podman/libvirt defaults are the same everywhere).
LOCAL_BRIDGE = re.compile(r"^(docker\d*|br-[0-9a-f]{12}|podman\d*|cni-podman\d*|cni\d*|virbr\d*|lxcbr\d*|lxdbr\d*)$")


def _host_label(h: Host) -> str:
    if h.kind == HostKind.CONTAINER:
        return h.container_name or h.hostname or f"#{h.id}"
    return (h.hostname or f"#{h.id}").split(".")[0]


def _host_node(h: Host) -> dict:
    return {
        "id": f"h{h.id}",
        "type": h.kind,
        "host_id": h.id,
        "label": _host_label(h),
        "hostname": h.hostname,
        "os_id": h.os_id,
        "os_pretty_name": h.os_pretty_name,
        "state": h.container_state,
        "image": h.image,
        "parent_host": f"h{h.parent_id}" if h.parent_id else None,
    }


@router.get("/map")
def node_map(
    session: SessionDep,
    containers: bool = Query(True, description="include containers"),
    ipv6: bool = Query(False, description="include IPv6 subnets"),
    devices: bool = Query(True, description="include unknown devices found by network scans"),
):
    """Hosts, containers and subnets as a graph for the node map.

    Subnets of local bridges (docker0, br-*, podman*, virbr* and container networks) exist with
    the same CIDR on many hosts, so they get one node per host instead of linking unrelated hosts.
    """
    visible = [Host.is_active == True]  # noqa: E712
    if not containers:
        visible.append(Host.kind == HostKind.HOST)
    hosts = {h.id: h for h in session.exec(select(Host).where(*visible))}

    rows = session.exec(
        select(IpAddress.host_id, IpAddress.address, IpAddress.interface_name, NetworkInterface.kind, Subnet)
        .join(Host, Host.id == IpAddress.host_id)
        .join(Subnet, Subnet.id == IpAddress.subnet_id)
        .outerjoin(NetworkInterface, NetworkInterface.id == IpAddress.interface_id)
        .where(*visible)
        .order_by(IpAddress.address)
    ).all()

    def is_local(iface: str | None, kind: str | None) -> bool:
        return kind == "container-network" or bool(iface and LOCAL_BRIDGE.match(iface))

    local_subnets = {
        sid for sid, flags in _group(rows, lambda r: r[4].id, lambda r: is_local(r[2], r[3])).items() if all(flags)
    }

    nodes = [_host_node(h) for h in hosts.values()]
    subnet_nodes: dict[str, dict] = {}
    edges: dict[tuple[str, str], dict] = {}
    for host_id, address, _iface, _kind, subnet in rows:
        if subnet.family == 6 and not ipv6:
            continue
        host = hosts[host_id]
        if subnet.id in local_subnets:
            owner = host.parent_id or host.id
            node_id = f"s{subnet.id}@h{owner}"
        else:
            owner, node_id = None, f"s{subnet.id}"
        if node_id not in subnet_nodes:
            subnet_nodes[node_id] = {
                "id": node_id, "type": "subnet", "subnet_id": subnet.id, "label": subnet.cidr,
                "name": subnet.name, "family": subnet.family, "vlan": subnet.vlan,
                "local": owner is not None, "owner": f"h{owner}" if owner else None,
            }
        edge = edges.setdefault((f"h{host_id}", node_id), {
            "id": f"e{host_id}-{node_id}", "source": f"h{host_id}", "target": node_id,
            "type": "address", "addresses": [],
        })
        edge["addresses"].append(address)

    if devices:
        _add_devices(session, hosts, local_subnets, subnet_nodes, nodes, edges, ipv6)

    # containers without any network (host network, stopped) hang directly on their host
    connected = {src for src, _ in edges}
    for h in hosts.values():
        if h.parent_id and f"h{h.id}" not in connected and h.parent_id in hosts:
            edges[(f"h{h.id}", f"h{h.parent_id}")] = {
                "id": f"c{h.id}", "source": f"h{h.id}", "target": f"h{h.parent_id}", "type": "container",
                "addresses": [],
            }

    return {"nodes": nodes + list(subnet_nodes.values()), "edges": list(edges.values())}


def _add_devices(session, hosts, local_subnets, subnet_nodes, nodes, edges, ipv6) -> None:
    """Unknown devices from network scans ("?" nodes), attached to their subnet."""
    from .devices import device_rows

    subnets: dict[int, Subnet] = {}
    for dev in device_rows(session, unknown_only=True, include_ignored=False, include_stale=False):
        sub = subnets.get(dev.subnet_id) or session.get(Subnet, dev.subnet_id)
        subnets[dev.subnet_id] = sub
        if sub is None or (sub.family == 6 and not ipv6):
            continue
        owner = None
        if dev.subnet_id in local_subnets:  # e.g. a scanned Docker network: per host
            seen_by = hosts.get(dev.seen_by_host_id)
            owner = (seen_by.parent_id or seen_by.id) if seen_by else dev.seen_by_host_id
        node_id = f"s{sub.id}@h{owner}" if owner else f"s{sub.id}"
        if node_id not in subnet_nodes:  # scanned network without inventoried hosts
            subnet_nodes[node_id] = {
                "id": node_id, "type": "subnet", "subnet_id": sub.id, "label": sub.cidr, "name": sub.name,
                "family": sub.family, "vlan": sub.vlan, "local": owner is not None,
                "owner": f"h{owner}" if owner else None,
            }
        short_name = dev.hostname.split(".")[0] if dev.hostname else None
        nodes.append({
            "id": f"d{dev.id}", "type": "device", "device_id": dev.id,
            "label": dev.label or short_name or dev.address, "named": bool(dev.label),
            "address": dev.address, "hostname": dev.hostname, "mac": dev.mac, "ports": dev.ports,
            "first_seen": dev.first_seen, "last_seen": dev.last_seen, "seen_by": dev.seen_by,
            "seen_by_host_id": dev.seen_by_host_id,
        })
        edges[(f"d{dev.id}", node_id)] = {
            "id": f"ed{dev.id}", "source": f"d{dev.id}", "target": node_id, "type": "device",
            "addresses": [dev.address],
        }


def _group(rows, key, value) -> dict:
    out = defaultdict(list)
    for r in rows:
        out[key(r)].append(value(r))
    return out


@router.get("/search")
def search(session: SessionDep, q: str = Query(..., min_length=1), limit: int = Query(10, ge=1, le=100)):
    """Global search over hosts, containers, operating systems, packages, services, IPs and ports."""
    q = q.strip()
    ql = q.lower()
    active = Host.is_active == True  # noqa: E712

    hosts = session.exec(
        select(Host).where(active, Host.kind == HostKind.HOST,
                           contains_ci(Host.hostname, q) | contains_ci(Host.fqdn, q) | contains_ci(Host.machine_id, q))
        .order_by(Host.hostname).limit(limit)
    ).all()

    parent = Host.__table__.alias("parent")
    containers = session.exec(
        select(Host, parent.c.hostname)
        .join(parent, parent.c.id == Host.parent_id)
        .where(active, Host.kind == HostKind.CONTAINER,
               contains_ci(Host.container_name, q) | contains_ci(Host.image, q) | contains_ci(Host.hostname, q))
        .order_by(Host.container_name).limit(limit)
    ).all()

    os_rows = session.exec(
        select(Host.os_id, Host.os_version_id, Host.os_pretty_name,
               func.sum(case((Host.kind == HostKind.HOST, 1), else_=0)),
               func.sum(case((Host.kind == HostKind.CONTAINER, 1), else_=0)))
        .where(active, contains_ci(Host.os_pretty_name, q) | contains_ci(Host.os_id, q) | contains_ci(Host.os_codename, q))
        .group_by(Host.os_id, Host.os_version_id, Host.os_pretty_name)
        .order_by(Host.os_id, Host.os_version_id).limit(limit)
    ).all()

    pkg_rows = session.exec(
        select(Package.name, Package.manager, func.count(distinct(Package.host_id)), func.count(distinct(Package.version)))
        .join(Host, Host.id == Package.host_id)
        .where(active, contains_ci(Package.name, q) | contains_ci(Package.source_name, q))
        .group_by(Package.name, Package.manager)
        .order_by(case((func.lower(Package.name) == ql, 0), else_=1), func.count(distinct(Package.host_id)).desc(),
                  Package.name)
        .limit(limit)
    ).all()

    svc_rows = session.exec(
        select(Service.name, func.count(distinct(Service.host_id)),
               func.sum(case((Service.active_state == "active", 1), else_=0)))
        .join(Host, Host.id == Service.host_id)
        .where(active, contains_ci(Service.name, q))
        .group_by(Service.name)
        .order_by(case((func.lower(Service.name) == ql, 0), else_=1), func.count(distinct(Service.host_id)).desc())
        .limit(limit)
    ).all()

    addr_rows = session.exec(
        select(IpAddress, Host).join(Host, Host.id == IpAddress.host_id)
        .where(active, IpAddress.address.like(f"{q}%"))
        .order_by(IpAddress.address).limit(limit)
    ).all() if re.fullmatch(r"[0-9a-fA-F:.]+", q) else []

    port_rows = session.exec(
        select(Port, Host).join(Host, Host.id == Port.host_id)
        .where(active, Port.port == int(q))
        .order_by(Host.hostname, Port.protocol).limit(limit)
    ).all() if q.isdigit() and int(q) < 65536 else []

    # "CVE-2024-6119", "cve-2024", "2024-6119"
    cve_rows = []
    m = re.fullmatch(r"(?i)(?:cve-?)?(\d{4})(?:-(\d*))?", q)
    if m and (ql.startswith("cve") or m.group(2) is not None):
        pattern = f"CVE-{m.group(1)}" + (f"-{m.group(2)}" if m.group(2) is not None else "")
        affected_hosts = func.count(distinct(case((Host.is_active, VulnFinding.host_id))))
        cve_rows = session.exec(
            select(Cve.id, Cve.severity, Cve.summary, Cve.kev, affected_hosts)
            .outerjoin(VulnFinding, VulnFinding.cve_id == Cve.id)
            .outerjoin(Host, Host.id == VulnFinding.host_id)
            .where(Cve.id.like(f"{pattern}%"))
            .group_by(Cve.id, Cve.severity, Cve.summary, Cve.kev)
            .order_by(case((Cve.id == pattern, 0), else_=1), affected_hosts.desc(), Cve.id.desc())
            .limit(limit)
        ).all()

    from .devices import device_rows

    device_hits = device_rows(session, unknown_only=True, include_ignored=False, include_stale=True, q=q)[:limit]

    def where(h: Host) -> dict:
        return {"host_id": h.id, "kind": h.kind, "hostname": h.hostname, "container_name": h.container_name}

    return {
        "query": q,
        "cves": [{"id": i, "severity": sv, "summary": sm, "kev": k, "hosts": nh or 0}
                 for i, sv, sm, k, nh in cve_rows],
        "hosts": [HostRead.model_validate(h) for h in hosts],
        "containers": [{**HostRead.model_validate(h).model_dump(), "parent_hostname": ph} for h, ph in containers],
        "os": [
            {"os_id": i, "os_version_id": v, "os_pretty_name": p, "hosts": nh or 0, "containers": nc or 0}
            for i, v, p, nh, nc in os_rows
        ],
        "packages": [{"name": n, "manager": m, "hosts": nh, "versions": nv} for n, m, nh, nv in pkg_rows],
        "services": [{"name": n, "hosts": nh, "active": na or 0} for n, nh, na in svc_rows],
        "addresses": [{**where(h), "address": a.address, "prefix_len": a.prefix_len, "interface": a.interface_name}
                      for a, h in addr_rows],
        "devices": [d.model_dump(mode="json") for d in device_hits],
        "ports": [{**where(h), "protocol": p.protocol, "bind_address": p.bind_address, "port": p.port,
                   "process_name": p.process_name, "published_port": p.published_port} for p, h in port_rows],
    }


@router.get("/os")
def os_overview(session: SessionDep):
    """Operating systems of active hosts and containers with counts."""
    rows = session.exec(
        select(Host.os_id, Host.os_version_id, Host.os_pretty_name,
               func.sum(case((Host.kind == HostKind.HOST, 1), else_=0)),
               func.sum(case((Host.kind == HostKind.CONTAINER, 1), else_=0)))
        .where(Host.is_active == True)  # noqa: E712
        .group_by(Host.os_id, Host.os_version_id, Host.os_pretty_name)
        .order_by(Host.os_id, Host.os_version_id)
    ).all()
    return [
        {"os_id": i, "os_version_id": v, "os_pretty_name": p, "hosts": nh or 0, "containers": nc or 0}
        for i, v, p, nh, nc in rows
    ]


@router.get("/summary")
def summary(session: SessionDep):
    """Counts for the header of the web interface."""
    active = Host.is_active == True  # noqa: E712
    kinds = dict(session.exec(select(Host.kind, func.count()).where(active).group_by(Host.kind)).all())
    return {
        "hosts": kinds.get(HostKind.HOST, 0),
        "containers": kinds.get(HostKind.CONTAINER, 0),
        "packages": session.exec(
            select(func.count()).select_from(Package).join(Host, Host.id == Package.host_id).where(active)
        ).one(),
        "subnets": session.exec(select(func.count()).select_from(Subnet)).one(),
        "last_scan": session.exec(select(Scan.received_at).order_by(Scan.received_at.desc()).limit(1)).first(),
    }

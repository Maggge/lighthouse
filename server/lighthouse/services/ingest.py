"""Applies an agent ScanReport to the database.

For every inventory section the current-state table is diffed against the report:
new entries are inserted, changed entries updated, missing entries deleted. Every
relevant difference is appended to ``change_event`` (the history). Entries without
changes only get their ``last_seen`` bumped (one bulk UPDATE per table).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, SQLModel, select

from ..models import (
    ChangeAction,
    ChangeEvent,
    CronJob,
    EntityType,
    Host,
    HostKind,
    HostSetting,
    IpAddress,
    NetworkInterface,
    Package,
    Port,
    Scan,
    Service,
    Subnet,
    as_utc,
    utcnow,
)
from ..schemas.report import ContainerReport, HostFacts, Inventory, ScanReport

# Settings whose value changes all the time; they are kept current but not written to history.
VOLATILE_SETTINGS = {"updates.pending_count", "updates.security_pending_count"}
# boot_time is derived from uptime and jitters by a few seconds between scans.
BOOT_TIME_TOLERANCE = timedelta(minutes=2)

HOST_FACT_FIELDS = [f for f in HostFacts.model_fields if f != "machine_id"]
CONTAINER_FIELDS = {  # report field -> Host column
    "container_id": "container_id",
    "image": "image",
    "image_id": "image_id",
    "state": "container_state",
    "rootless": "rootless",
}


# --------------------------------------------------------------------------- helpers


def normalize(value: Any) -> Any:
    """Normalize values so that report data and DB data compare equal."""
    if isinstance(value, datetime):
        return as_utc(value).replace(microsecond=0)
    if isinstance(value, str):
        return value.strip()
    return value


def _to_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


@dataclass
class EntitySpec:
    model: type[SQLModel]
    entity_type: str
    key_fields: tuple[str, ...]
    fields: tuple[str, ...]  # columns copied from the report and compared
    tracked: tuple[str, ...]  # subset of fields that is written to the history
    key_format: Callable[[tuple], str] = lambda k: ":".join(str(p) for p in k)
    volatile: Callable[[dict], bool] = lambda _d: False
    # History key, if coarser than the row key. Packages: rows are (manager, name, arch, version)
    # so several installed versions (kernels) are kept, history is per (manager, name, arch).
    # A group with exactly one removed and one added row is recorded as "changed" (an upgrade).
    history_key_fields: tuple[str, ...] | None = None

    def key_of(self, obj: Any) -> tuple:
        return self._extract(obj, self.key_fields)

    def history_key_of(self, obj: Any) -> str:
        return self.key_format(self._extract(obj, self.history_key_fields or self.key_fields))

    @staticmethod
    def _extract(obj: Any, names: tuple[str, ...]) -> tuple:
        get = obj.get if isinstance(obj, dict) else lambda f: getattr(obj, f)
        return tuple(normalize(get(f)) for f in names)

    def history_value(self, data: dict, only: Iterable[str] | None = None) -> str | None:
        names = list(only) if only is not None else list(self.tracked)
        if not names:
            return None
        if len(self.tracked) == 1:
            return _to_text(data.get(self.tracked[0]))
        return json.dumps({n: _to_text(data.get(n)) for n in names}, sort_keys=True)


PACKAGE_SPEC = EntitySpec(
    Package,
    EntityType.PACKAGE,
    key_fields=("manager", "name", "arch", "version"),
    fields=("manager", "name", "arch", "version", "source_name", "source_version", "origin", "installed_at"),
    tracked=("version",),
    history_key_fields=("manager", "name", "arch"),
)
SERVICE_SPEC = EntitySpec(
    Service,
    EntityType.SERVICE,
    key_fields=("name",),
    fields=("name", "unit_type", "description", "load_state", "active_state", "sub_state",
            "unit_file_state", "exec_path", "package_name"),
    tracked=("load_state", "active_state", "unit_file_state", "exec_path"),
)
CRONJOB_SPEC = EntitySpec(
    CronJob,
    EntityType.CRONJOB,
    key_fields=("source", "entry_hash"),
    fields=("source", "user", "schedule", "command", "entry_hash"),
    tracked=("user", "schedule", "command"),
    key_format=lambda k: f"{k[0]}#{k[1][:12]}",
)
SETTING_SPEC = EntitySpec(
    HostSetting,
    EntityType.SETTING,
    key_fields=("key",),
    fields=("category", "key", "value"),
    tracked=("value",),
    volatile=lambda d: d["key"] in VOLATILE_SETTINGS,
)
INTERFACE_SPEC = EntitySpec(
    NetworkInterface,
    EntityType.INTERFACE,
    key_fields=("name",),
    fields=("name", "mac", "state", "mtu", "kind"),
    tracked=("mac", "state", "mtu"),
)
ADDRESS_SPEC = EntitySpec(
    IpAddress,
    EntityType.ADDRESS,
    key_fields=("address",),
    fields=("interface_id", "interface_name", "address", "prefix_len", "family", "scope", "subnet_id"),
    tracked=("interface_name", "prefix_len"),
)
PORT_SPEC = EntitySpec(
    Port,
    EntityType.PORT,
    key_fields=("protocol", "bind_address", "port"),
    fields=("protocol", "bind_address", "port", "process_name", "service_name",
            "published_address", "published_port"),
    tracked=("process_name", "published_address", "published_port"),
    key_format=lambda k: f"{k[0]}/{k[1] or '*'}/{k[2]}",
)


@dataclass
class IngestContext:
    session: Session
    scan: Scan | None  # None for changes not caused by a scan (e.g. CVE matching)
    now: datetime = field(default_factory=utcnow)
    # entity_type -> Counter(added/changed/removed)
    stats: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))

    def event(self, host_id: int, entity_type: str, key: str, action: str,
              old: str | None = None, new: str | None = None) -> None:
        self.session.add(ChangeEvent(
            host_id=host_id, scan_id=self.scan.id if self.scan else None, recorded_at=self.now,
            entity_type=entity_type, entity_key=key[:512], action=action,
            old_value=old, new_value=new,
        ))
        self.stats[entity_type][action] += 1

    @property
    def change_count(self) -> int:
        return sum(sum(c.values()) for c in self.stats.values())

    def summary(self) -> dict[str, dict[str, int]]:
        return {k: dict(v) for k, v in self.stats.items() if v}


# --------------------------------------------------------------------------- generic sync


def _update_row(ctx: IngestContext, host_id: int, spec: EntitySpec, row: SQLModel, data: dict) -> None:
    old_data = {f: normalize(getattr(row, f)) for f in spec.fields}
    changed = [f for f in spec.fields if old_data[f] != data[f]]
    if not changed:
        return
    for f in changed:
        setattr(row, f, data[f])
    tracked_changed = [f for f in spec.tracked if f in changed]
    if tracked_changed and not spec.volatile(data):
        ctx.event(host_id, spec.entity_type, spec.history_key_of(data), ChangeAction.CHANGED,
                  old=spec.history_value(old_data, tracked_changed),
                  new=spec.history_value(data, tracked_changed))


def sync_collection(ctx: IngestContext, host_id: int, spec: EntitySpec, items: list[dict]) -> None:
    session = ctx.session
    model = spec.model
    existing = {spec.key_of(row): row for row in session.exec(select(model).where(model.host_id == host_id))}

    incoming: dict[tuple, dict] = {}
    for item in items:  # later duplicates win
        data = {f: normalize(item.get(f)) for f in spec.fields}
        incoming[spec.key_of(data)] = data

    added: list[dict] = []
    for key, data in incoming.items():
        row = existing.pop(key, None)
        if row is None:
            added.append(data)
        else:
            _update_row(ctx, host_id, spec, row, data)
    removed = list(existing.values())  # rows not reported any more

    if spec.history_key_fields:
        # Pair one removed + one added row of the same history key -> an upgrade/downgrade.
        added_by: dict[str, list[dict]] = defaultdict(list)
        removed_by: dict[str, list[SQLModel]] = defaultdict(list)
        for data in added:
            added_by[spec.history_key_of(data)].append(data)
        for row in removed:
            removed_by[spec.history_key_of(row)].append(row)
        paired: set[int] = set()
        for hkey, new_rows in added_by.items():
            old_rows = removed_by.get(hkey, [])
            if len(new_rows) == 1 and len(old_rows) == 1:
                _update_row(ctx, host_id, spec, old_rows[0], new_rows[0])
                paired.update((id(new_rows[0]), id(old_rows[0])))
        added = [d for d in added if id(d) not in paired]
        removed = [r for r in removed if id(r) not in paired]

    for data in added:
        session.add(model(host_id=host_id, first_seen=ctx.now, last_seen=ctx.now, **data))
        ctx.event(host_id, spec.entity_type, spec.history_key_of(data), ChangeAction.ADDED,
                  new=spec.history_value(data))
    for row in removed:
        old_data = {f: getattr(row, f) for f in spec.fields}
        ctx.event(host_id, spec.entity_type, spec.history_key_of(row), ChangeAction.REMOVED,
                  old=spec.history_value(old_data))
        session.delete(row)

    session.flush()
    # Everything still in the table was seen in this scan.
    session.exec(update(model).where(model.host_id == host_id).values(last_seen=ctx.now))


# --------------------------------------------------------------------------- sections


def _cron_hash(source: str, user: str | None, schedule: str | None, command: str) -> str:
    raw = "\x1f".join([source, user or "", schedule or "", command])
    return hashlib.sha256(raw.encode()).hexdigest()


def _unit_type(name: str) -> str:
    return name.rsplit(".", 1)[-1] if "." in name else "service"


def get_or_create_subnet(session: Session, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> int:
    cidr = str(network)
    subnet = session.exec(select(Subnet).where(Subnet.cidr == cidr)).first()
    if subnet:
        return subnet.id
    try:
        with session.begin_nested():
            subnet = Subnet(cidr=cidr, family=network.version)
            session.add(subnet)
            session.flush()
            return subnet.id
    except IntegrityError:  # created concurrently by another scan
        return session.exec(select(Subnet.id).where(Subnet.cidr == cidr)).one()


def _sync_network(ctx: IngestContext, host_id: int, inv: Inventory) -> None:
    interfaces = inv.interfaces or []
    sync_collection(ctx, host_id, INTERFACE_SPEC, [i.model_dump(exclude={"addresses"}) for i in interfaces])
    iface_ids = dict(ctx.session.exec(
        select(NetworkInterface.name, NetworkInterface.id).where(NetworkInterface.host_id == host_id)
    ).all())

    addresses: list[dict] = []
    for iface in interfaces:
        for addr in iface.addresses:
            try:
                ip_if = ipaddress.ip_interface(f"{addr.address.split('%', 1)[0]}/{addr.prefix_len}")
            except ValueError:
                continue
            ip = ip_if.ip
            subnet_id = None
            if not (ip.is_loopback or ip.is_link_local):
                subnet_id = get_or_create_subnet(ctx.session, ip_if.network)
            addresses.append({
                "interface_id": iface_ids.get(iface.name),
                "interface_name": iface.name,
                "address": str(ip),
                "prefix_len": addr.prefix_len,
                "family": ip.version,
                "scope": addr.scope,
                "subnet_id": subnet_id,
            })
    sync_collection(ctx, host_id, ADDRESS_SPEC, addresses)


def sync_inventory(ctx: IngestContext, host_id: int, inv: Inventory) -> None:
    def wanted(section: str) -> bool:
        return getattr(inv, section) is not None and section not in inv.errors

    if wanted("packages"):
        sync_collection(ctx, host_id, PACKAGE_SPEC, [p.model_dump() for p in inv.packages])
    if wanted("services"):
        services = []
        for s in inv.services:
            d = s.model_dump()
            d["unit_type"] = d["unit_type"] or _unit_type(s.name)
            services.append(d)
        sync_collection(ctx, host_id, SERVICE_SPEC, services)
    if wanted("cronjobs"):
        jobs = []
        for c in inv.cronjobs:
            d = c.model_dump()
            d["entry_hash"] = _cron_hash(c.source, c.user, c.schedule, c.command)
            jobs.append(d)
        sync_collection(ctx, host_id, CRONJOB_SPEC, jobs)
    if wanted("settings"):
        settings = [
            {"key": k, "value": None if v is None else str(v), "category": k.split(".", 1)[0] if "." in k else "general"}
            for k, v in inv.settings.items()
        ]
        sync_collection(ctx, host_id, SETTING_SPEC, settings)
    if wanted("interfaces"):
        _sync_network(ctx, host_id, inv)
    if wanted("ports"):
        sync_collection(ctx, host_id, PORT_SPEC, [p.model_dump() for p in inv.ports])


def _apply_fields(ctx: IngestContext, host: Host, values: dict[str, Any]) -> None:
    """Set host columns and record per-field history (entity_key = column name)."""
    for column, new in values.items():
        new = normalize(new)
        old = normalize(getattr(host, column))
        if old == new:
            continue
        if column == "boot_time" and old and new and abs(new - old) <= BOOT_TIME_TOLERANCE:
            continue
        setattr(host, column, new)
        action = ChangeAction.ADDED if old is None else ChangeAction.CHANGED
        ctx.event(host.id, EntityType.HOST, column, action, old=_to_text(old), new=_to_text(new))


def _sync_containers(ctx: IngestContext, parent: Host, containers: list[ContainerReport],
                     failed_runtimes: set[str]) -> None:
    session = ctx.session
    existing = {
        (c.container_runtime, c.container_name): c
        for c in session.exec(select(Host).where(Host.parent_id == parent.id))
    }
    seen: set[tuple[str, str]] = set()

    for rep in containers:
        key = (rep.runtime, rep.name)
        if key in seen:
            continue
        seen.add(key)
        key_str = f"{rep.runtime}:{rep.name}"
        ctr = existing.get(key)
        if ctr is None:
            ctr = Host(kind=HostKind.CONTAINER, parent_id=parent.id, container_runtime=rep.runtime,
                       container_name=rep.name, first_seen=ctx.now)
            session.add(ctr)
            session.flush()
            ctx.event(parent.id, EntityType.CONTAINER, key_str, ChangeAction.ADDED, new=rep.image)
        elif not ctr.is_active:
            ctr.is_active = True
            ctx.event(parent.id, EntityType.CONTAINER, key_str, ChangeAction.ADDED, new=rep.image)

        values = {f: getattr(rep.host, f) for f in HOST_FACT_FIELDS if getattr(rep.host, f) is not None}
        values.update({col: getattr(rep, f) for f, col in CONTAINER_FIELDS.items()})
        _apply_fields(ctx, ctr, values)
        ctr.last_seen = ctx.now
        ctr.last_scan_id = ctx.scan.id
        sync_inventory(ctx, ctr.id, rep)

    for key, ctr in existing.items():
        if key[0] in failed_runtimes:  # runtime could not be queried -> keep its containers
            continue
        if key not in seen and ctr.is_active:
            ctr.is_active = False
            ctx.event(parent.id, EntityType.CONTAINER, f"{key[0]}:{key[1]}", ChangeAction.REMOVED, old=ctr.image)


# --------------------------------------------------------------------------- entry point


def ingest_report(session: Session, host: Host, report: ScanReport) -> tuple[Scan, dict[str, dict[str, int]]]:
    """Apply a report for ``host``. The caller commits."""
    all_errors = dict(report.errors)
    for c in report.containers or []:
        all_errors.update({f"{c.runtime}:{c.name}:{k}": v for k, v in c.errors.items()})

    scan = Scan(
        host_id=host.id,
        collected_at=normalize(report.collected_at),
        agent_version=report.agent_version,
        duration_ms=report.duration_ms,
        status="partial" if all_errors else "ok",
        errors=json.dumps(all_errors) if all_errors else None,
    )
    session.add(scan)
    session.flush()
    ctx = IngestContext(session=session, scan=scan, now=scan.received_at)

    facts = {f: getattr(report.host, f) for f in HOST_FACT_FIELDS if getattr(report.host, f) is not None}
    _apply_fields(ctx, host, facts)
    sync_inventory(ctx, host.id, report)
    if report.containers is not None and "containers" not in report.errors:
        # errors {"containers:podman": "..."}: that runtime failed, don't mark its containers removed
        failed = {k.split(":", 1)[1] for k in report.errors if k.startswith("containers:")}
        _sync_containers(ctx, host, report.containers, failed)

    host.last_seen = ctx.now
    host.last_scan_id = scan.id
    if host.scan_requested_at is not None:
        # the request is fulfilled by a scan that started after it
        started = scan.received_at - timedelta(milliseconds=scan.duration_ms or 0)
        if started >= as_utc(host.scan_requested_at):
            host.scan_requested_at = None
            host.scan_request_reason = None
    host.is_active = True
    scan.change_count = ctx.change_count
    if report.network_scan is not None:
        from .netscan import store_network_scan

        store_network_scan(session, host, report.network_scan, ctx.now)
    session.flush()
    _enqueue_cve_matching(session, host)
    return scan, ctx.summary()


def _enqueue_cve_matching(session: Session, host: Host) -> None:
    """CVE matching runs in lighthouse-worker. The jobs are part of this transaction: if the scan
    is committed, the matching is guaranteed to happen."""
    from ..worker.queue import enqueue

    ids = [host.id] + list(session.exec(
        select(Host.id).where(Host.parent_id == host.id, Host.is_active)
    ).all())
    for host_id in ids:
        enqueue(session, "cve.match_host", {"host_id": host_id}, dedup_key=f"cve.match_host:{host_id}", priority=80)

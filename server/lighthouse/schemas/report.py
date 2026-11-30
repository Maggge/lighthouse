"""Scan payload sent by the agent (contract agent -> server)."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class _In(BaseModel):
    # Unknown fields are ignored so newer agents keep working against older servers.
    model_config = ConfigDict(extra="ignore")


class HostFacts(_In):
    machine_id: str | None = None
    hostname: str | None = None
    fqdn: str | None = None
    os_id: str | None = None
    os_version_id: str | None = None
    os_name: str | None = None
    os_pretty_name: str | None = None
    os_codename: str | None = None
    kernel_release: str | None = None
    kernel_version: str | None = None
    architecture: str | None = None
    virtualization: str | None = None
    boot_time: datetime | None = None


class PackageIn(_In):
    manager: str
    name: str
    version: str
    arch: str = ""
    source_name: str | None = None
    source_version: str | None = None
    origin: str | None = None
    installed_at: datetime | None = None


class ServiceIn(_In):
    name: str
    unit_type: str | None = None
    description: str | None = None
    load_state: str | None = None
    active_state: str | None = None
    sub_state: str | None = None
    unit_file_state: str | None = None
    exec_path: str | None = None
    package_name: str | None = None


class CronJobIn(_In):
    source: str
    user: str | None = None
    schedule: str | None = None
    command: str


class AddressIn(_In):
    address: str
    prefix_len: int
    scope: str | None = None


class InterfaceIn(_In):
    name: str
    mac: str | None = None
    state: str | None = None
    mtu: int | None = None
    kind: str | None = None
    addresses: list[AddressIn] = Field(default_factory=list)


class PortIn(_In):
    protocol: str
    port: int
    bind_address: str = ""
    process_name: str | None = None
    service_name: str | None = None
    published_address: str | None = None
    published_port: int | None = None


class Inventory(_In):
    """Everything that is collected for a host and, identically, for a container.

    A section that is ``None`` was not collected and is left untouched on the server.
    An empty list means "collected, nothing there" and removes existing entries.
    """

    packages: list[PackageIn] | None = None
    services: list[ServiceIn] | None = None
    cronjobs: list[CronJobIn] | None = None
    settings: dict[str, str | None] | None = None
    interfaces: list[InterfaceIn] | None = None
    ports: list[PortIn] | None = None
    # Collectors that failed: {"packages": "dpkg-query not found"}. Listed sections are not synced.
    errors: dict[str, str] = Field(default_factory=dict)


class ContainerReport(Inventory):
    runtime: str  # docker | podman
    name: str
    container_id: str | None = None
    image: str | None = None
    image_id: str | None = None
    state: str | None = None
    rootless: bool | None = None
    host: HostFacts = Field(default_factory=HostFacts)


class DiscoveredHostIn(_In):
    address: str = Field(max_length=64)
    mac: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    ports: list[int] = Field(default_factory=list)
    found_by: list[str] = Field(default_factory=list)  # icmp | tcp | arp


class ScannedSubnetIn(_In):
    cidr: str = Field(max_length=64)
    interface: str | None = Field(default=None, max_length=64)


class NetworkScanIn(_In):
    """Result of the optional network scan (enabled per host in the web interface)."""

    started_at: datetime | None = None
    duration_ms: int | None = None
    subnets: list[ScannedSubnetIn] = Field(default_factory=list)
    skipped: list[dict[str, str]] = Field(default_factory=list)
    ports_scanned: int | None = None
    addresses_scanned: int | None = None
    hosts: list[DiscoveredHostIn] = Field(default_factory=list)


class ScanReport(Inventory):
    agent_version: str | None = None
    collected_at: datetime | None = None
    duration_ms: int | None = None
    host: HostFacts
    # None = containers were not scanned (existing containers stay as they are)
    containers: list[ContainerReport] | None = None
    network_scan: NetworkScanIn | None = None

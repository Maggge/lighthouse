"""Response models for the read API."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from ..models.host import ContainerFieldsBase, HostFactsBase


class HostRead(HostFactsBase, ContainerFieldsBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    parent_id: int | None
    kind: str
    machine_id: str | None
    is_active: bool
    first_seen: datetime
    last_seen: datetime
    last_scan_id: int | None
    token_revoked: bool
    notes: str | None


class HostDetail(HostRead):
    containers: list[HostRead] = []
    counts: dict[str, int] = {}
    vulns: dict[str, int] = {}  # severity -> number of CVE findings


class PackageLocation(BaseModel):
    """Where a package is installed (for the CVE overview)."""

    host_id: int
    hostname: str | None
    kind: str
    parent_id: int | None
    container_name: str | None
    os_id: str | None
    os_version_id: str | None
    manager: str
    name: str
    version: str
    arch: str
    source_name: str | None
    source_version: str | None


class ServiceLocation(BaseModel):
    host_id: int
    hostname: str | None
    kind: str
    container_name: str | None
    name: str
    active_state: str | None
    unit_file_state: str | None
    package_name: str | None


class PortLocation(BaseModel):
    host_id: int
    hostname: str | None
    kind: str
    container_name: str | None
    protocol: str
    bind_address: str
    port: int
    process_name: str | None
    published_address: str | None
    published_port: int | None


class StateAt(BaseModel):
    """Value of an entity at a point in time, derived from the change history."""

    host_id: int
    entity_type: str
    entity_key: str
    at: datetime
    present: bool
    value: str | None
    since: datetime | None


class SubnetUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    vlan: int | None = None


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int | None
    username: str
    display_name: str | None
    email: str | None
    role: str
    auth_source: str
    is_active: bool
    created_at: datetime | None = None
    last_login: datetime | None = None
    password_changed_at: datetime | None = None

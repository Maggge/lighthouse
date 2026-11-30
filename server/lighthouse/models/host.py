from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class HostKind:
    HOST = "host"
    CONTAINER = "container"


class HostFactsBase(SQLModel):
    """Facts shared by real hosts and containers."""

    hostname: str | None = Field(default=None, max_length=255, index=True)
    fqdn: str | None = Field(default=None, max_length=255)

    os_id: str | None = Field(default=None, max_length=64, index=True)
    os_version_id: str | None = Field(default=None, max_length=64)
    os_name: str | None = Field(default=None, max_length=128)
    os_pretty_name: str | None = Field(default=None, max_length=255)
    os_codename: str | None = Field(default=None, max_length=64)

    kernel_release: str | None = Field(default=None, max_length=128)
    kernel_version: str | None = Field(default=None, max_length=255)
    architecture: str | None = Field(default=None, max_length=32)
    virtualization: str | None = Field(default=None, max_length=64)
    boot_time: datetime | None = None


class ContainerFieldsBase(SQLModel):
    container_runtime: str | None = Field(default=None, max_length=16)  # docker | podman
    container_name: str | None = Field(default=None, max_length=255)
    container_id: str | None = Field(default=None, max_length=128)
    image: str | None = Field(default=None, max_length=512)
    image_id: str | None = Field(default=None, max_length=128)
    container_state: str | None = Field(default=None, max_length=32)
    rootless: bool | None = None


class Host(HostFactsBase, ContainerFieldsBase, table=True):
    """A real host (server/client) or a container running on a host (parent_id set)."""

    __table_args__ = table_args(
        UniqueConstraint("parent_id", "container_runtime", "container_name", name="uq_host_container"),
    )

    id: int | None = Field(default=None, primary_key=True)
    parent_id: int | None = Field(default=None, foreign_key="host.id", ondelete="CASCADE", index=True)
    kind: str = Field(default=HostKind.HOST, max_length=16, index=True)

    # /etc/machine-id, only for kind=host
    machine_id: str | None = Field(default=None, max_length=64, unique=True)

    is_active: bool = Field(default=True, index=True)
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    last_scan_id: int | None = None

    # Agent auth (only kind=host). Only the sha256 of the token is stored.
    token_hash: str | None = Field(default=None, max_length=64, unique=True)
    token_created_at: datetime | None = None
    token_revoked: bool = False
    # Lighthouse wants a scan now (update verification, "Jetzt scannen"); the agent polls for it.
    scan_requested_at: datetime | None = None
    scan_request_reason: str | None = Field(default=None, max_length=255)

    notes: str | None = Field(default=None, max_length=1024)

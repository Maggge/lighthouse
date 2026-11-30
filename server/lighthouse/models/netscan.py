from datetime import datetime

from sqlalchemy import Text, UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class NetworkScanConfig(SQLModel, table=True):
    """Network scan settings of one host (set by an admin in the web interface)."""

    __tablename__ = "network_scan_config"
    __table_args__ = table_args()

    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE", primary_key=True)
    enabled: bool = False
    subnets: str = Field(default="[]", sa_type=Text)  # JSON list of CIDRs, empty = the host's own networks
    ports: str = Field(default="[]", sa_type=Text)  # JSON list of TCP ports, empty = agent default list
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=255)
    # last result reported by the agent
    last_run_at: datetime | None = None
    last_duration_ms: int | None = None
    last_summary: str | None = Field(default=None, sa_type=Text)  # JSON: subnets, skipped, counts


class DiscoveredDevice(SQLModel, table=True):
    """A device found by a network scan. "Unknown" = its address belongs to no inventoried host."""

    __tablename__ = "discovered_device"
    __table_args__ = table_args(UniqueConstraint("subnet_id", "address", name="uq_discovered_device"))

    id: int | None = Field(default=None, primary_key=True)
    subnet_id: int = Field(foreign_key="subnet.id", ondelete="CASCADE", index=True)
    address: str = Field(max_length=64, index=True)
    mac: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)  # reverse DNS
    ports: str = Field(default="[]", sa_type=Text)  # JSON list of open TCP ports
    found_by: str | None = Field(default=None, max_length=64)  # icmp,tcp,arp
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow, index=True)
    seen_by_host_id: int | None = Field(default=None, foreign_key="host.id", ondelete="SET NULL")
    # set by an admin: a name ("Drucker 2. OG") and/or hidden from the map
    label: str | None = Field(default=None, max_length=255)
    ignored: bool = False

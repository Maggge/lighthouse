from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import HostChild, table_args, utcnow


class Subnet(SQLModel, table=True):
    """Global subnet catalog. Auto-created on ingest; name/description maintained by IT."""

    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    cidr: str = Field(max_length=64, unique=True)
    family: int = 4
    name: str | None = Field(default=None, max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    vlan: int | None = None
    first_seen: datetime = Field(default_factory=utcnow)


class NetworkInterface(HostChild, table=True):
    __tablename__ = "network_interface"

    __table_args__ = table_args(UniqueConstraint("host_id", "name", name="uq_interface"))

    name: str = Field(max_length=64)
    mac: str | None = Field(default=None, max_length=32)
    state: str | None = Field(default=None, max_length=16)
    mtu: int | None = None
    kind: str | None = Field(default=None, max_length=32)  # physical, bridge, veth, container-network ...


class IpAddress(HostChild, table=True):
    __tablename__ = "ip_address"

    __table_args__ = table_args(UniqueConstraint("host_id", "address", name="uq_ip_address"))

    interface_id: int | None = Field(default=None, foreign_key="network_interface.id", ondelete="SET NULL")
    interface_name: str | None = Field(default=None, max_length=64)
    address: str = Field(max_length=64, index=True)
    prefix_len: int
    family: int  # 4 | 6
    scope: str | None = Field(default=None, max_length=16)  # global | link | host
    subnet_id: int | None = Field(default=None, foreign_key="subnet.id", ondelete="SET NULL", index=True)


class Port(HostChild, table=True):
    """Listening sockets on hosts and exposed ports of containers."""

    __table_args__ = table_args(UniqueConstraint("host_id", "protocol", "bind_address", "port", name="uq_port"))

    protocol: str = Field(max_length=8)  # tcp | udp
    bind_address: str = Field(default="", max_length=64)
    port: int = Field(index=True)
    process_name: str | None = Field(default=None, max_length=128)
    service_name: str | None = Field(default=None, max_length=255)
    # Container only: published mapping on the parent host
    published_address: str | None = Field(default=None, max_length=64)
    published_port: int | None = None

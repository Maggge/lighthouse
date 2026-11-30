from datetime import datetime

from sqlalchemy import Index, Text
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class Scan(SQLModel, table=True):
    """One row per received agent report."""

    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE", index=True)
    collected_at: datetime | None = None  # agent clock
    received_at: datetime = Field(default_factory=utcnow, index=True)  # server clock
    agent_version: str | None = Field(default=None, max_length=32)
    duration_ms: int | None = None
    change_count: int = 0
    status: str = Field(default="ok", max_length=16)  # ok | partial
    errors: str | None = Field(default=None, sa_type=Text)  # JSON: collector -> error message


class EntityType:
    HOST = "host"
    CONTAINER = "container"
    PACKAGE = "package"
    SERVICE = "service"
    CRONJOB = "cronjob"
    SETTING = "setting"
    INTERFACE = "interface"
    ADDRESS = "address"
    PORT = "port"
    VULNERABILITY = "vulnerability"


class ChangeAction:
    ADDED = "added"
    CHANGED = "changed"
    REMOVED = "removed"


class ChangeEvent(SQLModel, table=True):
    """Append-only history. A value is valid from recorded_at until the next event of the same entity."""

    __tablename__ = "change_event"

    __table_args__ = table_args(
        Index("ix_change_entity", "host_id", "entity_type", "entity_key", "recorded_at"),
    )

    id: int | None = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE")
    scan_id: int | None = Field(default=None, foreign_key="scan.id", ondelete="SET NULL")
    recorded_at: datetime = Field(default_factory=utcnow, index=True)
    entity_type: str = Field(max_length=16)
    # natural key, e.g. "dpkg:openssl:amd64", "nginx.service", "tcp/0.0.0.0/443"
    entity_key: str = Field(max_length=512)
    action: str = Field(max_length=16)
    # packages: plain version string; others: JSON of the tracked fields
    old_value: str | None = Field(default=None, sa_type=Text)
    new_value: str | None = Field(default=None, sa_type=Text)

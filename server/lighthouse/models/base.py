from datetime import UTC, datetime

from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    """Current time, timezone-aware UTC, second precision.

    SQLModel stores aware datetimes as UTC (also on SQLite/MariaDB, which have no
    timezone column type) and returns them as aware UTC again.
    """
    return datetime.now(UTC).replace(microsecond=0)


def as_utc(value: datetime | None) -> datetime | None:
    """Make a datetime aware UTC; naive values are interpreted as UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


# MariaDB/MySQL: binary collation so that comparisons are exact (case/accent sensitive)
# like in SQLite and Python. The server default (e.g. utf8mb4_uca1400_ai_ci) would treat
# "Foo" and "foo" as equal and break the unique keys. Ignored by SQLite.
MYSQL_TABLE_OPTS = {"mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_bin"}


def table_args(*items):
    """__table_args__ with constraints/indexes plus the MySQL table options."""
    return (*items, MYSQL_TABLE_OPTS)


class HostChild(SQLModel):
    """Common columns for all 'current state' tables that belong to a host."""

    id: int | None = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE", index=True)
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)

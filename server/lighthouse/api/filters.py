"""Shared query helpers for the read API."""

from sqlalchemy import func


def contains_ci(column, q: str):
    """Case-insensitive substring match (also on MariaDB's utf8mb4_bin) with LIKE wildcards escaped."""
    escaped = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return func.lower(column).like(f"%{escaped}%", escape="\\")

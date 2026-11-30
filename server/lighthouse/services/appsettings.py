"""Settings made in the web interface, stored as JSON in app_setting."""

from __future__ import annotations

import json
from typing import Any

from sqlmodel import Session

from ..models import AppSetting, utcnow

NOTIFY = "notify"
NOTIFY_DEFAULTS = {"enabled": True, "recipients": [], "planned_threshold": "critical_kev"}


def get(session: Session, key: str, default: Any = None) -> Any:
    row = session.get(AppSetting, key)
    if row is None:
        return default
    try:
        return json.loads(row.value)
    except ValueError:
        return default


def put(session: Session, key: str, value: Any, user: str | None = None) -> None:
    """Store (the caller commits)."""
    row = session.get(AppSetting, key) or AppSetting(key=key)
    row.value = json.dumps(value)
    row.updated_at = utcnow()
    row.updated_by = user
    session.add(row)


def notify_settings(session: Session) -> dict:
    return {**NOTIFY_DEFAULTS, **(get(session, NOTIFY) or {})}

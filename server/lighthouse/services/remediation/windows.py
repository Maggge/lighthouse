"""Maintenance windows: weekly slots in a time zone (DST-aware, may cross midnight)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...models import MaintenanceWindow

DAY_NAMES = ("Mo", "Di", "Mi", "Do", "Fr", "Sa", "So")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


class WindowError(ValueError):
    pass


@dataclass(frozen=True)
class Slot:
    days: tuple[int, ...]  # Monday = 0
    start: time
    end: time  # <= start: ends on the next day

    def as_dict(self) -> dict:
        return {"days": list(self.days), "start": self.start.strftime("%H:%M"), "end": self.end.strftime("%H:%M")}


def zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise WindowError(f"Unbekannte Zeitzone „{name}“") from exc


def parse_slots(raw: list[dict] | str) -> list[Slot]:
    if isinstance(raw, str):
        raw = json.loads(raw or "[]")
    slots = []
    for item in raw:
        days = sorted({int(d) for d in item.get("days") or []})
        if not days or any(d < 0 or d > 6 for d in days):
            raise WindowError("Jeder Zeitraum braucht mindestens einen Wochentag")
        times = []
        for key in ("start", "end"):
            m = TIME_RE.match(str(item.get(key) or ""))
            if not m:
                raise WindowError(f"Ungültige Uhrzeit „{item.get(key)}“ (HH:MM)")
            times.append(time(int(m[1]), int(m[2])))
        if times[0] == times[1]:
            raise WindowError("Beginn und Ende dürfen nicht gleich sein")
        slots.append(Slot(tuple(days), times[0], times[1]))
    return slots


def intervals(slots: list[Slot], tz: ZoneInfo, after: datetime, days: int = 15) -> list[tuple[datetime, datetime]]:
    """Merged UTC intervals of all slots starting from the day before ``after``."""
    first: date = after.astimezone(tz).date() - timedelta(days=1)
    found = []
    for offset in range(days + 1):
        day = first + timedelta(days=offset)
        for slot in slots:
            if day.weekday() not in slot.days:
                continue
            start = datetime.combine(day, slot.start, tz)
            end_day = day if slot.end > slot.start else day + timedelta(days=1)
            end = datetime.combine(end_day, slot.end, tz)
            found.append((start.astimezone(UTC), end.astimezone(UTC)))
    found.sort()
    merged: list[tuple[datetime, datetime]] = []
    for start, end in found:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _parts(window: MaintenanceWindow) -> tuple[list[Slot], ZoneInfo]:
    return parse_slots(window.slots), zone(window.timezone)


def next_window(window: MaintenanceWindow | None, after: datetime) -> tuple[datetime, datetime | None]:
    """Start and end of the next window at or after ``after`` (``after`` itself if inside one).
    Without a window: (after, None) - any time."""
    if window is None:
        return after, None
    slots, tz = _parts(window)
    if not slots:
        raise WindowError(f"Wartungsfenster „{window.name}“ hat keine Zeiträume")
    for start, end in intervals(slots, tz, after):
        if end > after:
            return max(start, after), end
    raise WindowError(f"Wartungsfenster „{window.name}“ hat in den nächsten zwei Wochen keinen Termin")


def upcoming(window: MaintenanceWindow, after: datetime, n: int = 5) -> list[tuple[datetime, datetime]]:
    slots, tz = _parts(window)
    return [(s, e) for s, e in intervals(slots, tz, after, days=8 * max(1, n // 2 + 1)) if e > after][:n]


def fmt_local(value: datetime, tz_name: str, with_day: bool = True) -> str:
    """'Di 02.12. 22:00' in the given time zone."""
    local = value.astimezone(zone(tz_name))
    text = local.strftime("%d.%m. %H:%M")
    return f"{DAY_NAMES[local.weekday()]} {text}" if with_day else text

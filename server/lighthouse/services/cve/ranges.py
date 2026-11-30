"""Evaluation of OSV ``affected`` ranges with the package manager's version ordering.

OSV ECOSYSTEM ranges are lists of events (introduced / fixed / last_affected / limit).
Sorted by version, "introduced" switches to affected and "fixed" (or passing
"last_affected") switches back, see https://ossf.github.io/osv-schema/#evaluation
"""

from __future__ import annotations

from functools import cmp_to_key

from ..versions import compare

ZERO = "0"  # "introduced": "0" = since the beginning


def _event(ev: dict) -> tuple[str, str]:
    for kind in ("introduced", "fixed", "last_affected", "limit"):
        if kind in ev:
            return kind, str(ev[kind])
    return "unknown", ""


def _sorted_events(events: list[dict], manager: str) -> list[tuple[str, str]]:
    pairs = [_event(e) for e in events]

    def cmp(a: tuple[str, str], b: tuple[str, str]) -> int:
        if a[1] == b[1]:
            return 0
        if a[1] == ZERO:
            return -1
        if b[1] == ZERO:
            return 1
        return compare(manager, a[1], b[1])

    return sorted(pairs, key=cmp_to_key(cmp))


def _ge(manager: str, version: str, bound: str) -> bool:
    return bound == ZERO or compare(manager, version, bound) >= 0


def in_range(events: list[dict], version: str, manager: str) -> bool:
    affected = False
    for kind, bound in _sorted_events(events, manager):
        if kind == "introduced" and _ge(manager, version, bound):
            affected = True
        elif kind == "fixed" and _ge(manager, version, bound):
            affected = False
        elif kind == "last_affected" and bound != ZERO and compare(manager, version, bound) > 0:
            affected = False
    return affected


def evaluate(spec: dict, version: str, manager: str) -> tuple[bool, str | None]:
    """(affected, fixed version that would fix it or None) for one affected entry.

    ``spec`` is {"ranges": [[event, ...], ...], "versions": [...]} as stored in vuln_affected.
    """
    for events in spec.get("ranges") or []:
        if in_range(events, version, manager):
            fixes = [b for k, b in _sorted_events(events, manager)
                     if k == "fixed" and b != ZERO and compare(manager, b, version) > 0]
            return True, fixes[0] if fixes else None
    if version in (spec.get("versions") or ()):
        return True, None
    return False, None


def highest_fix(spec: dict, manager: str) -> str | None:
    """Highest "fixed" version of the entry (shown for the package in general)."""
    fixes = [b for events in spec.get("ranges") or [] for k, b in _sorted_events(events, manager)
             if k == "fixed" and b != ZERO]
    if not fixes:
        return None
    return max(fixes, key=cmp_to_key(lambda a, b: compare(manager, a, b)))

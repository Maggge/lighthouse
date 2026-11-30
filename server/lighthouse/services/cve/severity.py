"""Normalizes CVSS vectors and distribution ratings to one scale."""

from __future__ import annotations

import re

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from ...models import Severity

# Debian security tracker urgency
DEBIAN_URGENCY = {
    "unimportant": Severity.NEGLIGIBLE,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}
# Ubuntu priority, Red Hat / Alma / Rocky impact
WORDS = {
    "negligible": Severity.NEGLIGIBLE,
    "untriaged": None,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "important": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
_SUMMARY_IMPACT = re.compile(r"^(Critical|Important|Moderate|Low):", re.I)


def from_score(score: float | None) -> str:
    if score is None:
        return Severity.UNKNOWN
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.NEGLIGIBLE


def cvss_score(vector: str) -> float | None:
    try:
        if vector.startswith("CVSS:4"):
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3"):
            return float(CVSS3(vector).scores()[0])
        return float(CVSS2(vector).scores()[0])
    except (CVSSError, ValueError, KeyError, IndexError):
        return None


def best_cvss(severity_list: list[dict] | None) -> tuple[float | None, str | None]:
    """Highest-version CVSS entry of an OSV ``severity`` array: (score, vector)."""
    best: tuple[int, float | None, str | None] = (-1, None, None)
    for entry in severity_list or []:
        kind = entry.get("type", "")
        vector = entry.get("score") or ""
        rank = {"CVSS_V4": 4, "CVSS_V3": 3, "CVSS_V2": 2}.get(kind)
        if rank is None or rank <= best[0]:
            continue
        score = cvss_score(vector)
        if score is not None:
            best = (rank, score, vector)
    return best[1], best[2]


def distro_rating(record: dict, affected: dict) -> str | None:
    """Rating by the distribution itself, if any."""
    urgency = (affected.get("ecosystem_specific") or {}).get("urgency")
    if urgency:
        return DEBIAN_URGENCY.get(urgency.split()[0].lower())
    for entry in record.get("severity") or []:
        if entry.get("type") == "Ubuntu":
            return WORDS.get(str(entry.get("score", "")).lower())
    for key in ("severity", "impact"):
        value = (record.get("database_specific") or {}).get(key) or (affected.get("ecosystem_specific") or {}).get(key)
        if isinstance(value, str) and value.lower() in WORDS:
            return WORDS[value.lower()]
    m = _SUMMARY_IMPACT.match(record.get("summary") or "")
    return WORDS[m.group(1).lower()] if m else None


def worst(*severities: str | None) -> str:
    values = [s for s in severities if s]
    return min(values, key=lambda s: Severity.RANK.get(s, 99)) if values else Severity.UNKNOWN

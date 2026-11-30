"""Mail when an update with critical CVEs is planned (global recipient list, adjustable threshold)."""

from __future__ import annotations

import html
from datetime import UTC, timedelta

from sqlmodel import Session, select

from ...config import get_settings
from ...models import (
    Host, MaintenanceWindow, Remediation, RemediationItem, RemediationStatus, Severity, UpdatePolicy, utcnow,
)
from .. import appsettings, mail
from .webhook import base_url, target_name
from .windows import fmt_local

# threshold -> (worst severity that still counts, KEV counts regardless of severity)
THRESHOLDS = {
    "critical": ("critical", False),
    "critical_kev": ("critical", True),
    "high": ("high", False),
    "high_kev": ("high", True),
}
THRESHOLD_LABELS = {
    "critical": "Kritisch",
    "critical_kev": "Kritisch oder aktiv ausgenutzt (KEV)",
    "high": "Hoch oder höher",
    "high_kev": "Hoch oder höher oder KEV",
}
SEVERITY_LABELS = {"critical": "kritisch", "high": "hoch", "medium": "mittel", "low": "niedrig",
                   "negligible": "unbedeutend", "unknown": "unbekannt"}


def matches(item: RemediationItem, threshold: str) -> bool:
    worst, kev = THRESHOLDS.get(threshold, THRESHOLDS["critical_kev"])
    return Severity.RANK.get(item.severity, 99) <= Severity.RANK[worst] or (kev and item.kev)


def _timezone(session: Session, rem: Remediation) -> str:
    policy = session.get(UpdatePolicy, rem.host_id)
    window = session.get(MaintenanceWindow, policy.window_id) if policy and policy.window_id else None
    return window.timezone if window else get_settings().timezone


def _recipients(session: Session) -> list[str] | None:
    cfg = appsettings.notify_settings(session)
    if not cfg["enabled"] or not cfg["recipients"] or not mail.configured() and mail.deliver is None:
        return None
    return cfg["recipients"]


def _describe(item: RemediationItem) -> str:
    sev = SEVERITY_LABELS.get(item.severity, item.severity)
    return f"{item.cve_id} ({sev}{', KEV' if item.kev else ''})"


def planned(session: Session, rem: Remediation, items: list[RemediationItem], moved: bool = False) -> bool:
    """Queue the mail for ``items`` that reach the threshold and were not reported yet.
    Items are marked as reported even when mail is off (no flood when it is switched on later)."""
    cfg = appsettings.notify_settings(session)
    if moved:
        relevant = [i for i in items if i.notified_at is not None]
    else:
        relevant = [i for i in items if i.notified_at is None and matches(i, cfg["planned_threshold"])]
    if not relevant:
        return False
    now = utcnow()
    for item in relevant:
        item.notified_at = now
        session.add(item)
    to = _recipients(session)
    if to is None:
        return False

    host = session.get(Host, rem.host_id)
    parent = session.get(Host, host.parent_id) if host.parent_id else None
    name = target_name(host, parent)
    tz = _timezone(session, rem)
    when = fmt_local(rem.planned_for, tz)
    if rem.planned_for.replace(tzinfo=rem.planned_for.tzinfo or UTC) <= utcnow() + timedelta(minutes=1):
        when = f"sofort ({when})"
    crit = sum(1 for i in relevant if i.severity == Severity.CRITICAL)
    what = f"{crit} kritische CVE{'s' if crit != 1 else ''}" if crit == len(relevant) else \
        f"{len(relevant)} CVE{'s' if len(relevant) != 1 else ''}"
    pending = rem.status == RemediationStatus.PENDING_APPROVAL
    url = base_url(session)
    link = f"{url}/#/updates/{rem.id}" if url else ""
    if moved:
        subject = f"[Lighthouse] Update verschoben: {name} – {when}"
        lead = f"Das Update für {name} wurde auf {when} ({tz}) verschoben."
    else:
        subject = f"[Lighthouse] Update geplant: {name} – {what}, {when}"
        lead = f"Für {name} ist ein Update geplant für {when} ({tz})."
    if pending:
        subject += " (Freigabe nötig)"
        lead += " Es wartet noch auf die Freigabe durch einen Administrator."
    elif rem.reason == "auto":
        lead += " Es wird automatisch ausgelöst."

    rows = [(i.cve_id, SEVERITY_LABELS.get(i.severity, i.severity) + (" · KEV" if i.kev else ""), i.package,
             f"{i.installed_version} → {i.fixed_version}") for i in relevant]
    text_lines = [lead, ""]
    text_lines += [f"  {cve}  {sev:<16} {pkg}  {ver}" for cve, sev, pkg, ver in rows]
    text_lines += ["", "Wird die Lücke vorher anderweitig behoben (z. B. manuelles Update), entfällt der Lauf."]
    if link:
        text_lines += ["", f"Details: {link}"]
    text = "\n".join(text_lines) + "\n"

    def esc(v: str) -> str:
        return html.escape(v, quote=True)

    table = "".join(
        f"<tr><td style='padding:4px 10px 4px 0'><b>{esc(cve)}</b></td><td style='padding:4px 10px 4px 0'>{esc(sev)}"
        f"</td><td style='padding:4px 10px 4px 0'>{esc(pkg)}</td><td style='padding:4px 0;font-family:monospace'>"
        f"{esc(ver)}</td></tr>" for cve, sev, pkg, ver in rows)
    body = (
        f"<div style='font-family:system-ui,sans-serif;font-size:14px;color:#1d2433'>"
        f"<p>{esc(lead)}</p><table style='border-collapse:collapse;font-size:13px'>"
        f"<tr style='text-align:left;color:#667'><th>CVE</th><th>Schwere</th><th>Paket</th><th>installiert → Fix</th></tr>"
        f"{table}</table><p style='color:#667'>Wird die Lücke vorher anderweitig behoben (z. B. manuelles Update), "
        f"entfällt der Lauf.</p>"
        + (f"<p><a href='{esc(link)}'>{'Freigeben / Details' if pending else 'Details'} in Lighthouse</a></p>"
           if link else "")
        + "</div>"
    )
    mail.queue_mail(session, to, subject, text, body)
    return True


def items_of(session: Session, rem: Remediation) -> list[RemediationItem]:
    return list(session.exec(select(RemediationItem).where(RemediationItem.remediation_id == rem.id)).all())

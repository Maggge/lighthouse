"""Update runs: planning, triggering the webhook, callback, verification by a fresh scan.

All functions work in the caller's transaction (no commit) unless noted."""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timedelta

from sqlalchemy import update
from sqlmodel import Session, select

from ...config import get_settings
from ...models import (
    Cve, Host, ItemState, MaintenanceWindow, PolicyMode, Remediation, RemediationEvent, RemediationItem,
    RemediationStatus, Scan, Severity, UpdatePolicy, UpdateWebhook, VulnFinding, as_utc, utcnow,
)
from ...worker import queue
from ..crypto import SecretError
from ..versions import compare
from . import notify
from .webhook import TemplateError, build_context, render, send
from .windows import WindowError, fmt_local, next_window

log = logging.getLogger("lighthouse.remediation")
S = RemediationStatus
CALLBACK_PREFIX = "lhr_"
TRIGGER_GRACE = timedelta(seconds=60)


class PlanError(ValueError):
    pass


# --------------------------------------------------------------------------- helpers


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def event(session: Session, rem: Remediation, kind: str, message: str, user: str | None = None) -> None:
    session.add(RemediationEvent(remediation_id=rem.id, kind=kind, message=message, user=user, at=utcnow()))


def agent_host(session: Session, host: Host) -> Host:
    """The machine whose agent scans ``host`` (the parent of a container)."""
    return session.get(Host, host.parent_id) if host.parent_id else host


def request_scan(session: Session, host: Host, reason: str) -> Host:
    machine = agent_host(session, host)
    machine.scan_requested_at = utcnow()
    machine.scan_request_reason = reason[:255]
    session.add(machine)
    return machine


def scan_started(scan: Scan) -> datetime:
    """Server-clock estimate of when the agent started collecting."""
    return as_utc(scan.received_at) - timedelta(milliseconds=scan.duration_ms or 0)


def latest_scan(session: Session, host: Host) -> Scan | None:
    machine = agent_host(session, host)
    return session.exec(select(Scan).where(Scan.host_id == machine.id).order_by(Scan.id.desc())).first()


def findings_of(session: Session, host_id: int) -> dict[tuple[str, str], VulnFinding]:
    return {(f.cve_id, f.package): f for f in session.exec(select(VulnFinding).where(VulnFinding.host_id == host_id))}


def item_fixed(item: RemediationItem, finding: VulnFinding | None) -> tuple[bool, str | None]:
    """Is the fix of ``item`` installed? (No finding any more, or installed >= fix version.)"""
    if finding is None:
        return True, None
    try:
        return compare(item.manager, finding.installed_version, item.fixed_version) >= 0, finding.installed_version
    except ValueError:
        return False, finding.installed_version


def items_of(session: Session, rem: Remediation, states: tuple[str, ...] | None = None) -> list[RemediationItem]:
    stmt = select(RemediationItem).where(RemediationItem.remediation_id == rem.id)
    if states:
        stmt = stmt.where(RemediationItem.state.in_(states))
    return list(session.exec(stmt.order_by(RemediationItem.id)).all())


def meets(severity: str, kev: bool, min_severity: str, include_kev: bool) -> bool:
    return Severity.RANK.get(severity, 99) <= Severity.RANK.get(min_severity, 1) or (include_kev and kev)


def active_runs(session: Session, host_id: int) -> list[Remediation]:
    return list(session.exec(select(Remediation).where(Remediation.host_id == host_id,
                                                       Remediation.status.in_(S.ACTIVE))
                             .order_by(Remediation.id)).all())


def open_run(session: Session, host_id: int) -> Remediation | None:
    return session.exec(select(Remediation).where(Remediation.host_id == host_id, Remediation.status.in_(S.OPEN))
                        .order_by(Remediation.id)).first()


def window_of(session: Session, policy: UpdatePolicy | None) -> MaintenanceWindow | None:
    return session.get(MaintenanceWindow, policy.window_id) if policy and policy.window_id else None


def fixable_findings(session: Session, host_id: int, cves: list[str] | None = None) -> list[tuple[VulnFinding, bool]]:
    stmt = (select(VulnFinding, Cve.kev).outerjoin(Cve, Cve.id == VulnFinding.cve_id)
            .where(VulnFinding.host_id == host_id, VulnFinding.fixed_version.is_not(None)))
    if cves:
        stmt = stmt.where(VulnFinding.cve_id.in_([c.upper() for c in cves]))
    return [(f, bool(kev)) for f, kev in session.exec(stmt).all()]


def eligible(session: Session, host: Host, policy: UpdatePolicy) -> list[tuple[VulnFinding, bool]]:
    """Findings the policy wants fixed and that are not part of a run yet. What already failed
    (or was cancelled) with the same fix version is left to the admin ("Erneut versuchen")."""
    candidates = [(f, kev) for f, kev in fixable_findings(session, host.id)
                  if meets(f.severity, kev, policy.min_severity, policy.include_kev)]
    if not candidates:
        return []
    joined = select(RemediationItem.cve_id, RemediationItem.package, RemediationItem.fixed_version).join(
        Remediation, Remediation.id == RemediationItem.remediation_id).where(Remediation.host_id == host.id)
    active = {(c, p) for c, p, _v in session.exec(
        joined.where(Remediation.status.in_(S.ACTIVE), RemediationItem.state == ItemState.OPEN)).all()}
    given_up = set(session.exec(joined.where(
        Remediation.status.in_((S.FAILED, S.PARTIAL, S.CANCELLED)),
        RemediationItem.state.in_((ItemState.OPEN, ItemState.NOT_FIXED)))).all())
    return [(f, kev) for f, kev in candidates
            if (f.cve_id, f.package) not in active and (f.cve_id, f.package, f.fixed_version) not in given_up]


# --------------------------------------------------------------------------- planning


def schedule_jobs(session: Session, rem: Remediation, policy: UpdatePolicy | None) -> None:
    now = utcnow()
    planned_for = as_utc(rem.planned_for)
    queue.enqueue(session, "remediation.trigger", {"id": rem.id}, dedup_key=f"remediation.trigger:{rem.id}",
                  run_after=planned_for, reschedule=True, priority=40, max_attempts=3)
    prescan = policy.prescan_minutes if policy else 0
    if prescan > 0 and planned_for - now > timedelta(minutes=2):
        queue.enqueue(session, "remediation.prescan", {"id": rem.id}, dedup_key=f"remediation.prescan:{rem.id}",
                      run_after=max(now, planned_for - timedelta(minutes=prescan)), reschedule=True, priority=40)
    else:
        queue.cancel(session, f"remediation.prescan:{rem.id}")


def _when_text(session: Session, rem: Remediation, policy: UpdatePolicy | None) -> str:
    if as_utc(rem.planned_for) <= utcnow() + timedelta(minutes=1):
        return "sofort"
    window = window_of(session, policy)
    return fmt_local(rem.planned_for, window.timezone if window else get_settings().timezone)


def plan(session: Session, host: Host, rows: list[tuple[VulnFinding, bool]], reason: str,
         user: str | None = None, when: str = "window", policy: UpdatePolicy | None = None) -> Remediation | None:
    """Create the open run of ``host`` or add ``rows`` to it. ``when``: "window" (next maintenance
    window) or "now". Manual runs (reason "manual") need no approval."""
    policy = policy or session.get(UpdatePolicy, host.id)
    if policy is None or policy.webhook_id is None:
        raise PlanError("Für dieses Ziel ist kein Update-Webhook hinterlegt")
    if not rows and when != "now":
        return None
    now = utcnow()
    window = window_of(session, policy)
    rem = open_run(session, host.id)
    created = rem is None
    if created:
        pending = reason == "auto" and policy.mode == PolicyMode.APPROVAL
        rem = Remediation(host_id=host.id, webhook_id=policy.webhook_id, reason=reason, created_by=user,
                          created_at=now, status=S.PENDING_APPROVAL if pending else S.SCHEDULED)
        if reason == "manual":
            rem.approved_at, rem.approved_by = now, user
    existing = {(i.cve_id, i.package) for i in items_of(session, rem)} if not created else set()
    new_items = [
        RemediationItem(cve_id=f.cve_id, package=f.package, manager=f.manager, installed_version=f.installed_version,
                        fixed_version=f.fixed_version, severity=f.severity, kev=kev)
        for f, kev in sorted(rows, key=lambda r: (Severity.RANK.get(r[0].severity, 99), r[0].cve_id))
        if (f.cve_id, f.package) not in existing
    ]
    if created and not new_items:
        raise PlanError("Keine Lücken mit verfügbarem Fix")
    if not created and not new_items and when != "now":
        return rem

    urgent = policy.kev_outside_window and any(i.kev for i in new_items)
    if when == "now" or urgent:
        rem.planned_for, rem.window_end = now, None
    elif created:
        try:
            rem.planned_for, rem.window_end = next_window(window, now)
        except WindowError as exc:
            raise PlanError(str(exc)) from exc
    if not created:
        rem.webhook_id = policy.webhook_id
        if reason == "manual" and rem.status == S.PENDING_APPROVAL:
            rem.status, rem.approved_at, rem.approved_by = S.SCHEDULED, now, user
    session.add(rem)
    session.flush()
    for item in new_items:
        item.remediation_id = rem.id
        session.add(item)
    session.flush()

    when_text = _when_text(session, rem, policy)
    who = "manuell" if reason == "manual" else "automatisch"
    if created:
        msg = f"{who.capitalize()} geplant für {when_text}: {len(new_items)} Lücke(n)"
        if rem.status == S.PENDING_APPROVAL:
            msg += " – wartet auf Freigabe"
        event(session, rem, "planned", msg, user)
    elif new_items:
        event(session, rem, "items_added", f"{len(new_items)} weitere Lücke(n) hinzugefügt "
              f"({', '.join(i.cve_id for i in new_items[:5])}{' …' if len(new_items) > 5 else ''})", user)
    if when == "now" and not created:
        event(session, rem, "moved", "Auf sofort vorgezogen", user)
    elif urgent and not created:
        event(session, rem, "moved", "Aktiv ausgenutzte Lücke (KEV): auf sofort vorgezogen", user)
    if rem.status == S.SCHEDULED:
        schedule_jobs(session, rem, policy)
    notify.planned(session, rem, items_of(session, rem, (ItemState.OPEN,)))
    return rem


def finish(session: Session, rem: Remediation, status: str, message: str, user: str | None = None) -> None:
    rem.status = status
    rem.finished_at = utcnow()
    if status == S.FAILED:
        rem.error = message
        for item in items_of(session, rem, (ItemState.OPEN,)):
            item.state = ItemState.NOT_FIXED
            session.add(item)
    session.add(rem)
    event(session, rem, status, message, user)
    for kind in ("trigger", "prescan", "rescan", "deadline"):
        queue.cancel(session, f"remediation.{kind}:{rem.id}")


def refresh_open(session: Session, rem: Remediation) -> list[RemediationItem]:
    """Drop items that are fixed meanwhile; a run with nothing left becomes obsolete."""
    findings = findings_of(session, rem.host_id)
    remaining, done = [], []
    for item in items_of(session, rem, (ItemState.OPEN,)):
        fixed, version = item_fixed(item, findings.get((item.cve_id, item.package)))
        if fixed:
            item.state, item.result_version = ItemState.OBSOLETE, version
            session.add(item)
            done.append(item)
        else:
            remaining.append(item)
    if not remaining:
        finish(session, rem, S.OBSOLETE,
               "Alle Lücken sind bereits behoben (z. B. durch ein manuelles Update) – der Lauf entfällt.")
    elif done:
        event(session, rem, "items_obsolete", f"Bereits behoben, entfällt: {', '.join(i.cve_id for i in done[:8])}"
              f"{' …' if len(done) > 8 else ''}")
    return remaining


# --------------------------------------------------------------------------- verification


def verify(session: Session, rem: Remediation, host: Host, force: bool = False) -> bool:
    """Evaluate the latest scan for an in-flight run. Success is accepted from any scan after
    the trigger; failure only from a scan after the callback (without callback: after the
    settle time), or with ``force`` (deadline). Returns True when the run was finished."""
    scan = latest_scan(session, host)
    if scan is None or rem.triggered_at is None:
        return False
    started = scan_started(scan)
    # strictly later: timestamps have second precision, a scan of the same second may predate the update
    if started <= as_utc(rem.triggered_at):
        return False
    webhook = session.get(UpdateWebhook, rem.webhook_id) if rem.webhook_id else None
    if rem.callback_at is not None:
        decisive_after = as_utc(rem.callback_at)
    elif webhook is not None and webhook.use_callback:
        decisive_after = None
    else:
        decisive_after = as_utc(rem.triggered_at) + timedelta(minutes=webhook.settle_minutes if webhook else 0)
    decisive = force or (decisive_after is not None and started > decisive_after)

    findings = findings_of(session, host.id)
    items = items_of(session, rem, (ItemState.OPEN,))
    results = [(item, *item_fixed(item, findings.get((item.cve_id, item.package)))) for item in items]
    fixed = [i for i, ok, _v in results if ok]
    if len(fixed) < len(results) and not decisive:
        return False
    for item, ok, version in results:
        item.state = ItemState.FIXED if ok else ItemState.NOT_FIXED
        item.result_version = version
        session.add(item)
    rem.verified_scan_id = scan.id
    n = len(results)
    if len(fixed) == n:
        finish(session, rem, S.VERIFIED, f"Scan #{scan.id}: {'alle ' if n > 1 else ''}{n} Lücke(n) behoben")
    elif fixed:
        still = [i.cve_id for i, ok, _v in results if not ok]
        finish(session, rem, S.PARTIAL, f"Scan #{scan.id}: {len(fixed)} von {n} behoben, offen: "
               f"{', '.join(still[:8])}{' …' if len(still) > 8 else ''}")
    else:
        finish(session, rem, S.FAILED, f"Scan #{scan.id}: Update ausgeführt, aber keine der {n} Lücken behoben")
    return True


def after_match(session: Session, host: Host) -> None:
    """Called after the CVE matching of ``host``: obsolete/verify its runs, plan new ones."""
    if not host.is_active:
        for rem in active_runs(session, host.id):
            finish(session, rem, S.CANCELLED, "Ziel ist nicht mehr aktiv")
        return
    for rem in active_runs(session, host.id):
        if rem.status in S.OPEN:
            refresh_open(session, rem)
        else:
            verify(session, rem, host)
    plan_auto(session, host)


def plan_auto(session: Session, host: Host) -> Remediation | None:
    policy = session.get(UpdatePolicy, host.id)
    if policy is None or policy.mode == PolicyMode.OFF or policy.webhook_id is None or not host.is_active:
        return None
    rows = eligible(session, host, policy)
    if not rows:
        return None
    try:
        return plan(session, host, rows, "auto", policy=policy)
    except PlanError as exc:
        log.warning("host %s: cannot plan update: %s", host.id, exc)
        return None


# --------------------------------------------------------------------------- job steps (commit themselves)


def trigger(session: Session, rem_id: int) -> None:
    """Send the webhook of a due run (job ``remediation.trigger``)."""
    rem = session.get(Remediation, rem_id)
    if rem is None or rem.status != S.SCHEDULED:
        return
    now = utcnow()
    host = session.get(Host, rem.host_id)
    policy = session.get(UpdatePolicy, rem.host_id)
    if host is None or not host.is_active:
        finish(session, rem, S.CANCELLED, "Ziel ist nicht mehr aktiv")
        session.commit()
        return
    if as_utc(rem.planned_for) > now + TRIGGER_GRACE:
        schedule_jobs(session, rem, policy)  # moved meanwhile
        session.commit()
        return
    webhook = session.get(UpdateWebhook, rem.webhook_id) if rem.webhook_id else None
    if webhook is None:
        finish(session, rem, S.FAILED, "Der Webhook dieses Laufs wurde gelöscht")
        session.commit()
        return
    if rem.window_end is not None and now >= as_utc(rem.window_end):
        try:
            rem.planned_for, rem.window_end = next_window(window_of(session, policy), now)
        except WindowError as exc:
            finish(session, rem, S.FAILED, f"Wartungsfenster verpasst, kein neuer Termin: {exc}")
            session.commit()
            return
        event(session, rem, "moved", "Wartungsfenster verpasst (lief kein Worker?) – verschoben auf "
              f"{_when_text(session, rem, policy)}")
        schedule_jobs(session, rem, policy)
        notify.planned(session, rem, items_of(session, rem, (ItemState.OPEN,)), moved=True)
        session.commit()
        return

    remaining = refresh_open(session, rem)
    if rem.status != S.SCHEDULED:
        session.commit()
        return
    if rem.prescan_requested_at is not None:
        scan = latest_scan(session, host)
        if scan is None or scan_started(scan) < as_utc(rem.prescan_requested_at):
            event(session, rem, "prescan_missing", "Vorab-Scan ist nicht eingetroffen – es gilt der Stand des "
                  f"letzten Scans{f' #{scan.id}' if scan else ''}")

    token = CALLBACK_PREFIX + secrets.token_urlsafe(24) if webhook.use_callback else None
    try:
        context, secret_values = build_context(session, rem, remaining, webhook, policy, token)
        if webhook.use_callback and not context["callback"]["url"]:
            raise TemplateError("Für den Callback ist LIGHTHOUSE_PUBLIC_URL nötig (oder einmal das "
                                "Webinterface als Admin öffnen)")
        req = render(webhook, context, secrets=secret_values)
    except (TemplateError, SecretError) as exc:
        finish(session, rem, S.FAILED, f"Webhook kann nicht erstellt werden: {exc}")
        session.commit()
        return

    # claim: only one worker sends (status scheduled -> running), committed before sending
    claimed = session.exec(update(Remediation).where(Remediation.id == rem.id, Remediation.status == S.SCHEDULED)
                           .values(status=S.RUNNING, triggered_at=now,
                                   callback_token_hash=hash_token(token) if token else None,
                                   request_excerpt=req.masked())).rowcount
    if claimed != 1:
        session.rollback()
        return
    event(session, rem, "triggering", f"Webhook „{webhook.name}“: {req.method} {req.url.split('?')[0]}")
    session.commit()

    result = send(req, webhook.timeout_s, webhook.verify_tls)

    session.refresh(rem)
    rem.http_status, rem.response_excerpt = result.status, result.body
    session.add(rem)
    now = utcnow()
    if not (result.ok or result.maybe_sent):
        if rem.status == S.RUNNING and rem.callback_at is None:
            finish(session, rem, S.FAILED, f"Webhook fehlgeschlagen: {result.error}")
        session.commit()
        return
    event(session, rem, "triggered", f"HTTP {result.status}" if result.ok else
          f"{result.error} – möglicherweise trotzdem gestartet, warte auf Rückmeldung")
    if rem.status == S.RUNNING and rem.callback_at is None:  # the callback may already have come
        if webhook.use_callback:
            rem.deadline_at = now + timedelta(minutes=webhook.verify_deadline_minutes)
        else:
            rem.status = S.VERIFYING
            rescan_at = now + timedelta(minutes=webhook.settle_minutes)
            queue.enqueue(session, "remediation.rescan", {"id": rem.id}, dedup_key=f"remediation.rescan:{rem.id}",
                          run_after=rescan_at, reschedule=True, priority=40)
            rem.deadline_at = rescan_at + timedelta(minutes=webhook.verify_deadline_minutes)
        _schedule_deadline(session, rem)
    session.add(rem)
    session.commit()


def _schedule_deadline(session: Session, rem: Remediation) -> None:
    queue.enqueue(session, "remediation.deadline", {"id": rem.id}, dedup_key=f"remediation.deadline:{rem.id}",
                  run_after=as_utc(rem.deadline_at), reschedule=True, priority=40)


def prescan(session: Session, rem_id: int) -> None:
    rem = session.get(Remediation, rem_id)
    if rem is None or rem.status != S.SCHEDULED:
        return
    host = session.get(Host, rem.host_id)
    machine = request_scan(session, host, f"Vorab-Scan für Update #{rem.id}")
    rem.prescan_requested_at = machine.scan_requested_at
    session.add(rem)
    event(session, rem, "prescan", f"Vorab-Scan bei {machine.hostname} angefordert")
    session.commit()


def rescan(session: Session, rem_id: int) -> None:
    rem = session.get(Remediation, rem_id)
    if rem is None or rem.status != S.VERIFYING:
        return
    host = session.get(Host, rem.host_id)
    machine = request_scan(session, host, f"Prüfung von Update #{rem.id}")
    rem.scan_requested_at = machine.scan_requested_at
    session.add(rem)
    event(session, rem, "scan_requested", f"Scan bei {machine.hostname} angefordert")
    session.commit()


def deadline(session: Session, rem_id: int) -> None:
    rem = session.get(Remediation, rem_id)
    if rem is None or rem.status not in S.IN_FLIGHT or rem.deadline_at is None:
        return
    if as_utc(rem.deadline_at) > utcnow() + TRIGGER_GRACE:
        _schedule_deadline(session, rem)
        session.commit()
        return
    host = session.get(Host, rem.host_id)
    if host is not None and verify(session, rem, host, force=True):
        session.commit()
        return
    until = as_utc(rem.deadline_at).strftime("%H:%M UTC")
    if rem.status == S.RUNNING:
        finish(session, rem, S.FAILED, f"Keine Rückmeldung der Pipeline (Callback) bis {until}")
    else:
        finish(session, rem, S.FAILED, f"Kein Scan nach dem Update bis {until} – läuft der Agent ≥ 0.4.0 "
               "mit Poll-Timer?")
    session.commit()


def sweep(session: Session) -> dict[str, int]:
    """Safety net (every 15 minutes): lost jobs, deadlines, policies changed meanwhile."""
    now = utcnow()
    counts = {"cancelled": 0, "triggered": 0, "deadline": 0, "planned": 0}
    rows = session.exec(select(Remediation, Host).join(Host, Host.id == Remediation.host_id)
                        .where(Remediation.status.in_(S.ACTIVE))).all()
    for rem, host in rows:
        if not host.is_active:
            finish(session, rem, S.CANCELLED, "Ziel ist nicht mehr aktiv")
            counts["cancelled"] += 1
        elif rem.status == S.SCHEDULED and as_utc(rem.planned_for) <= now:
            queue.enqueue(session, "remediation.trigger", {"id": rem.id}, dedup_key=f"remediation.trigger:{rem.id}",
                          priority=40, max_attempts=3)
            counts["triggered"] += 1
        elif rem.status in S.IN_FLIGHT and rem.deadline_at is not None and as_utc(rem.deadline_at) <= now:
            queue.enqueue(session, "remediation.deadline", {"id": rem.id},
                          dedup_key=f"remediation.deadline:{rem.id}", priority=40)
            counts["deadline"] += 1
    session.commit()
    for policy, host in session.exec(select(UpdatePolicy, Host).join(Host, Host.id == UpdatePolicy.host_id)
                                     .where(UpdatePolicy.mode != PolicyMode.OFF, Host.is_active)).all():
        if plan_auto(session, host) is not None:
            counts["planned"] += 1
        session.commit()
    return counts


# --------------------------------------------------------------------------- admin actions


def approve(session: Session, rem: Remediation, user: str) -> None:
    if rem.status != S.PENDING_APPROVAL:
        raise PlanError("Der Lauf wartet nicht auf Freigabe")
    now = utcnow()
    policy = session.get(UpdatePolicy, rem.host_id)
    if rem.window_end is not None and now >= as_utc(rem.window_end):
        try:
            rem.planned_for, rem.window_end = next_window(window_of(session, policy), now)
        except WindowError as exc:
            raise PlanError(str(exc)) from exc
    rem.status, rem.approved_at, rem.approved_by = S.SCHEDULED, now, user
    session.add(rem)
    event(session, rem, "approved", f"Freigegeben – Ausführung {_when_text(session, rem, policy)}", user)
    schedule_jobs(session, rem, policy)


def cancel(session: Session, rem: Remediation, user: str) -> None:
    if rem.status not in S.ACTIVE:
        raise PlanError("Der Lauf ist bereits abgeschlossen")
    msg = "Abgebrochen" if rem.status in S.OPEN else "Abgebrochen – eine bereits gestartete Pipeline läuft weiter"
    finish(session, rem, S.CANCELLED, msg, user)


def callback(session: Session, rem: Remediation, status: str, message: str | None, url: str | None) -> None:
    """Report of the pipeline/playbook. ``status``: running | success | failed."""
    if rem.status not in S.IN_FLIGHT:
        raise PlanError(f"Lauf ist im Status „{rem.status}“")
    if url:
        rem.external_url = url[:1024]
    if message:
        rem.callback_message = message[:4000]
    text = f"Rückmeldung: {status}" + (f" – {message[:300]}" if message else "")
    if status == "running":
        event(session, rem, "callback", text)
        session.add(rem)
        return
    now = utcnow()
    rem.callback_at, rem.callback_status = now, status
    if status == "failed":
        session.add(rem)
        event(session, rem, "callback", text)
        finish(session, rem, S.FAILED, f"Pipeline meldet Fehler{': ' + message[:500] if message else ''}")
        return
    webhook = session.get(UpdateWebhook, rem.webhook_id) if rem.webhook_id else None
    host = session.get(Host, rem.host_id)
    machine = request_scan(session, host, f"Prüfung von Update #{rem.id}")
    rem.status = S.VERIFYING
    rem.scan_requested_at = machine.scan_requested_at
    rem.deadline_at = now + timedelta(minutes=webhook.verify_deadline_minutes if webhook else 120)
    session.add(rem)
    event(session, rem, "callback", text)
    event(session, rem, "scan_requested", f"Scan bei {machine.hostname} angefordert")
    _schedule_deadline(session, rem)

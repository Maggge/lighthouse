"""Automatic updates: webhooks, maintenance windows, policies per host/container, update runs,
the pipeline callback and mail notification settings."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlmodel import Session, select

from ..config import get_settings
from ..models import (
    Host, ItemState, MaintenanceWindow, PolicyMode, Remediation, RemediationEvent, RemediationItem,
    RemediationStatus, Scan, Severity, UpdatePolicy, UpdateWebhook, utcnow,
)
from ..security import AdminUser, SessionDep, require_admin, require_user
from ..services import appsettings, crypto, mail
from ..services.remediation import notify, planner, webhook as wh
from ..services.remediation.windows import WindowError, next_window, parse_slots, upcoming, zone

router = APIRouter(prefix="/api/v1", tags=["updates"], dependencies=[Depends(require_user)])
callback_router = APIRouter(prefix="/api/v1", tags=["updates"])
S = RemediationStatus
POLL_AGENT_VERSION = (0, 4, 0)
HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
EMAIL = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def remember_base_url(request: Request, session: SessionDep) -> None:
    """Without LIGHTHOUSE_PUBLIC_URL, links and callbacks use the URL admins open Lighthouse with."""
    if get_settings().public_url:
        return
    url = str(request.base_url).rstrip("/")
    if appsettings.get(session, "server.base_url") != url:
        appsettings.put(session, "server.base_url", url)
        session.commit()


Admin = [Depends(require_admin), Depends(remember_base_url)]


def _bad(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_400_BAD_REQUEST, detail)


def _get(session: Session, model, obj_id: int, what: str):
    obj = session.get(model, obj_id)
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{what} nicht gefunden")
    return obj


# =========================================================================== webhooks


class HeaderIn(BaseModel):
    name: str
    value: str | None = Field(default=None, description="secret headers: empty = keep the stored value")
    secret: bool = False


class HeaderOut(BaseModel):
    name: str
    value: str | None  # None for secret headers
    secret: bool
    has_value: bool


class VariableDef(BaseModel):
    name: str
    label: str | None = Field(default=None, max_length=255)
    secret: bool = False
    required: bool = False
    default: str | None = Field(default=None, max_length=2000)


class WebhookIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    method: str = "POST"
    url: str = Field(min_length=1, max_length=4000)
    headers: list[HeaderIn] = Field(default_factory=list)
    body_type: str = "json"
    body: str = Field(default="", max_length=20000)
    variables: list[VariableDef] = Field(default_factory=list)
    timeout_s: int = Field(default=30, ge=1, le=120)
    verify_tls: bool = True
    use_callback: bool = True
    settle_minutes: int = Field(default=30, ge=0, le=1440)
    verify_deadline_minutes: int = Field(default=120, ge=5, le=10080)


class WebhookOut(BaseModel):
    id: int
    name: str
    description: str | None
    method: str
    url: str
    headers: list[HeaderOut]
    body_type: str
    body: str
    variables: list[VariableDef]
    timeout_s: int
    verify_tls: bool
    use_callback: bool
    settle_minutes: int
    verify_deadline_minutes: int
    used_by: int
    updated_at: datetime
    updated_by: str | None


def _webhook_out(session: Session, w: UpdateWebhook) -> WebhookOut:
    used = session.exec(select(func.count()).select_from(UpdatePolicy).where(UpdatePolicy.webhook_id == w.id)).one()
    return WebhookOut(
        id=w.id, name=w.name, description=w.description, method=w.method, url=w.url,
        headers=[HeaderOut(name=h["name"], value=None if h.get("secret") else h.get("value"),
                           secret=bool(h.get("secret")), has_value=bool(h.get("value")))
                 for h in wh.header_list(w)],
        body_type=w.body_type, body=w.body, variables=[VariableDef(**v) for v in wh.variable_defs(w)],
        timeout_s=w.timeout_s, verify_tls=w.verify_tls, use_callback=w.use_callback,
        settle_minutes=w.settle_minutes, verify_deadline_minutes=w.verify_deadline_minutes, used_by=used,
        updated_at=w.updated_at, updated_by=w.updated_by,
    )


def _apply_webhook(session: Session, w: UpdateWebhook, body: WebhookIn, user: str) -> None:
    method, body_type = body.method.upper(), body.body_type.lower()
    if method not in wh.METHODS:
        raise _bad(f"Methode muss eine von {', '.join(wh.METHODS)} sein")
    if body_type not in wh.BODY_TYPES:
        raise _bad("Body-Typ muss json, form oder none sein")
    names = [v.name for v in body.variables]
    for v in body.variables:
        if not wh.VAR_NAME.match(v.name):
            raise _bad(f"Ungültiger Variablenname „{v.name}“ (Buchstaben, Ziffern, _)")
    if len(set(names)) != len(names):
        raise _bad("Variablennamen müssen eindeutig sein")
    header_names = [h.name.lower() for h in body.headers]
    if len(set(header_names)) != len(header_names):
        raise _bad("Header-Namen müssen eindeutig sein")
    old = {h["name"].lower(): h for h in wh.header_list(w)} if w.id else {}
    headers, plain = [], {}
    for h in body.headers:
        if not HEADER_NAME.match(h.name):
            raise _bad(f"Ungültiger Header-Name „{h.name}“")
        value = h.value or ""
        if h.secret:
            if not value and old.get(h.name.lower(), {}).get("value"):
                stored = old[h.name.lower()]["value"]
                stored = stored if crypto.is_encrypted(stored) else crypto.encrypt(stored)
            else:
                stored = crypto.encrypt(value) if value else ""
        else:
            stored = value
        headers.append({"name": h.name, "value": stored, "secret": h.secret})
        plain[h.name] = value or "x"
    draft = UpdateWebhook(name=body.name, method=method, url=body.url.strip(), body_type=body_type, body=body.body,
                          headers=json.dumps(headers), variables=json.dumps([v.model_dump() for v in body.variables]))
    try:
        wh.render(draft, wh.sample_context([v.model_dump() for v in body.variables]), header_values=plain)
    except wh.TemplateError as exc:
        raise _bad(str(exc)) from exc
    w.name, w.description, w.method, w.url = body.name.strip(), body.description, method, body.url.strip()
    w.headers, w.body_type, w.body, w.variables = draft.headers, body_type, body.body, draft.variables
    w.timeout_s, w.verify_tls, w.use_callback = body.timeout_s, body.verify_tls, body.use_callback
    w.settle_minutes, w.verify_deadline_minutes = body.settle_minutes, body.verify_deadline_minutes
    w.updated_at, w.updated_by = utcnow(), user
    clash = session.exec(select(UpdateWebhook).where(UpdateWebhook.name == w.name)).first()
    if clash is not None and clash.id != w.id:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Es gibt schon einen Webhook „{w.name}“")


@router.get("/update-webhooks", response_model=list[WebhookOut])
def list_webhooks(session: SessionDep):
    return [_webhook_out(session, w) for w in session.exec(select(UpdateWebhook).order_by(UpdateWebhook.name))]


@router.get("/update-webhooks/{webhook_id}", response_model=WebhookOut)
def get_webhook(webhook_id: int, session: SessionDep):
    return _webhook_out(session, _get(session, UpdateWebhook, webhook_id, "Webhook"))


@router.post("/update-webhooks", response_model=WebhookOut, status_code=201, dependencies=Admin)
def create_webhook(body: WebhookIn, session: SessionDep, user: AdminUser):
    w = UpdateWebhook(url="")
    _apply_webhook(session, w, body, user.username)
    session.add(w)
    session.commit()
    return _webhook_out(session, w)


@router.put("/update-webhooks/{webhook_id}", response_model=WebhookOut, dependencies=Admin)
def update_webhook(webhook_id: int, body: WebhookIn, session: SessionDep, user: AdminUser):
    w = _get(session, UpdateWebhook, webhook_id, "Webhook")
    _apply_webhook(session, w, body, user.username)
    session.add(w)
    session.commit()
    return _webhook_out(session, w)


@router.delete("/update-webhooks/{webhook_id}", status_code=204, dependencies=Admin)
def delete_webhook(webhook_id: int, session: SessionDep):
    w = _get(session, UpdateWebhook, webhook_id, "Webhook")
    if _webhook_out(session, w).used_by:
        raise HTTPException(status.HTTP_409_CONFLICT, "Webhook wird noch in Update-Richtlinien verwendet")
    for rem in session.exec(select(Remediation).where(Remediation.webhook_id == w.id,
                                                      Remediation.status.in_(S.ACTIVE))):
        planner.finish(session, rem, S.CANCELLED, "Webhook wurde gelöscht")
    session.delete(w)
    session.commit()
    return Response(status_code=204)


class PreviewRequest(BaseModel):
    host_id: int


class PreviewOut(BaseModel):
    request: str | None
    error: str | None = None
    warnings: list[str] = []
    status: int | None = None
    response: str | None = None


def _preview_parts(session: Session, w: UpdateWebhook, host_id: int, test: bool):
    host = _get(session, Host, host_id, "Host")
    policy = session.get(UpdatePolicy, host.id)
    if policy is not None and policy.webhook_id != w.id:
        policy = None
    rem = Remediation(id=0, host_id=host.id, reason="manual", planned_for=utcnow())
    items = [RemediationItem(remediation_id=0, cve_id=f.cve_id, package=f.package, manager=f.manager,
                             installed_version=f.installed_version, fixed_version=f.fixed_version,
                             severity=f.severity, kev=kev)
             for f, kev in planner.fixable_findings(session, host.id)]
    token = None if test else "lhr_beispiel"
    return rem, items, policy, token


@router.post("/update-webhooks/{webhook_id}/preview", response_model=PreviewOut, dependencies=Admin)
def preview_webhook(webhook_id: int, body: PreviewRequest, session: SessionDep):
    """The request this webhook would send for the host's fixable findings (secrets masked)."""
    w = _get(session, UpdateWebhook, webhook_id, "Webhook")
    rem, items, policy, token = _preview_parts(session, w, body.host_id, test=False)
    try:
        context, secret_values = wh.build_context(session, rem, items, w, policy, token, mask_secrets=True)
        req = wh.render(w, context, secrets=secret_values)
    except (wh.TemplateError, crypto.SecretError) as exc:
        return PreviewOut(request=None, error=str(exc))
    warnings = [f"„{d.get('label') or d['name']}“ ist für diesen Host/Container nicht gesetzt"
                for d in wh.variable_defs(w) if d.get("required") and not context["vars"].get(d["name"])]
    if not items:
        warnings.append("Keine Lücken mit Fix – die Listen (packages, cves …) sind leer")
    return PreviewOut(request=req.masked(), warnings=warnings)


@router.post("/update-webhooks/{webhook_id}/test", response_model=PreviewOut, dependencies=Admin)
def test_webhook(webhook_id: int, body: PreviewRequest, session: SessionDep):
    """Really sends the request (with ``test`` = true in the template context, no callback token)."""
    w = _get(session, UpdateWebhook, webhook_id, "Webhook")
    rem, items, policy, _token = _preview_parts(session, w, body.host_id, test=True)
    try:
        context, secret_values = wh.build_context(session, rem, items, w, policy, None, test=True)
        req = wh.render(w, context, secrets=secret_values)
    except (wh.TemplateError, crypto.SecretError) as exc:
        return PreviewOut(request=None, error=str(exc))
    result = wh.send(req, w.timeout_s, w.verify_tls)
    return PreviewOut(request=req.masked(), error=result.error, status=result.status, response=result.body)


# =========================================================================== maintenance windows


class SlotIn(BaseModel):
    days: list[int]
    start: str
    end: str


class WindowIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    timezone: str | None = None
    slots: list[SlotIn] = Field(min_length=1, max_length=50)


class Occurrence(BaseModel):
    start: datetime
    end: datetime


class WindowOut(BaseModel):
    id: int
    name: str
    description: str | None
    timezone: str
    slots: list[SlotIn]
    upcoming: list[Occurrence]
    used_by: int
    updated_at: datetime
    updated_by: str | None


def _window_out(session: Session, w: MaintenanceWindow) -> WindowOut:
    used = session.exec(select(func.count()).select_from(UpdatePolicy).where(UpdatePolicy.window_id == w.id)).one()
    try:
        nxt = [Occurrence(start=s, end=e) for s, e in upcoming(w, utcnow())]
    except WindowError:
        nxt = []
    return WindowOut(id=w.id, name=w.name, description=w.description, timezone=w.timezone,
                     slots=[SlotIn(**s) for s in json.loads(w.slots or "[]")], upcoming=nxt, used_by=used,
                     updated_at=w.updated_at, updated_by=w.updated_by)


def _check_window(body: WindowIn) -> tuple[str, str]:
    tz = body.timezone or get_settings().timezone
    try:
        zone(tz)
        slots = parse_slots([s.model_dump() for s in body.slots])
    except WindowError as exc:
        raise _bad(str(exc)) from exc
    return tz, json.dumps([s.as_dict() for s in slots])


@router.get("/maintenance-windows", response_model=list[WindowOut])
def list_windows(session: SessionDep):
    return [_window_out(session, w) for w in session.exec(select(MaintenanceWindow).order_by(MaintenanceWindow.name))]


@router.post("/maintenance-windows/preview", response_model=list[Occurrence], dependencies=[Depends(require_admin)])
def preview_window(body: WindowIn):
    tz, slots = _check_window(body)
    return [Occurrence(start=s, end=e) for s, e in upcoming(MaintenanceWindow(name=body.name, timezone=tz, slots=slots),
                                                             utcnow())]


def _save_window(session: Session, w: MaintenanceWindow, body: WindowIn, user: str) -> WindowOut:
    w.timezone, w.slots = _check_window(body)
    w.name, w.description, w.updated_at, w.updated_by = body.name.strip(), body.description, utcnow(), user
    clash = session.exec(select(MaintenanceWindow).where(MaintenanceWindow.name == w.name)).first()
    if clash is not None and clash.id != w.id:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Es gibt schon ein Wartungsfenster „{w.name}“")
    session.add(w)
    session.commit()
    return _window_out(session, w)


@router.post("/maintenance-windows", response_model=WindowOut, status_code=201, dependencies=Admin)
def create_window(body: WindowIn, session: SessionDep, user: AdminUser):
    return _save_window(session, MaintenanceWindow(name=body.name), body, user.username)


@router.put("/maintenance-windows/{window_id}", response_model=WindowOut, dependencies=Admin)
def update_window(window_id: int, body: WindowIn, session: SessionDep, user: AdminUser):
    """Runs already planned keep their time; new runs use the changed window."""
    return _save_window(session, _get(session, MaintenanceWindow, window_id, "Wartungsfenster"), body, user.username)


@router.delete("/maintenance-windows/{window_id}", status_code=204, dependencies=Admin)
def delete_window(window_id: int, session: SessionDep):
    w = _get(session, MaintenanceWindow, window_id, "Wartungsfenster")
    if _window_out(session, w).used_by:
        raise HTTPException(status.HTTP_409_CONFLICT, "Wartungsfenster wird noch in Update-Richtlinien verwendet")
    session.delete(w)
    session.commit()
    return Response(status_code=204)


# =========================================================================== runs


class RunSummary(BaseModel):
    id: int
    host_id: int
    target: str
    kind: str
    status: str
    reason: str
    webhook: str | None
    planned_for: datetime
    window_end: datetime | None
    triggered_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    created_by: str | None
    approved_by: str | None
    items: int
    fixed: int
    open: int
    max_severity: str | None
    kev: bool
    error: str | None


class ItemOut(BaseModel):
    cve_id: str
    package: str
    manager: str
    installed_version: str
    fixed_version: str
    severity: str
    kev: bool
    state: str
    result_version: str | None


class EventOut(BaseModel):
    at: datetime
    kind: str
    message: str
    user: str | None


class RunDetail(RunSummary):
    parent_id: int | None
    webhook_id: int | None
    uses_callback: bool
    approved_at: datetime | None
    prescan_requested_at: datetime | None
    request_excerpt: str | None
    http_status: int | None
    response_excerpt: str | None
    callback_at: datetime | None
    callback_status: str | None
    callback_message: str | None
    external_url: str | None
    scan_requested_at: datetime | None
    deadline_at: datetime | None
    verified_scan_id: int | None
    timezone: str
    item_list: list[ItemOut]
    events: list[EventOut]


def _summaries(session: Session, rems: list[Remediation]) -> list[RunSummary]:
    if not rems:
        return []
    ids = [r.id for r in rems]
    items: dict[int, list[RemediationItem]] = {}
    for item in session.exec(select(RemediationItem).where(RemediationItem.remediation_id.in_(ids))):
        items.setdefault(item.remediation_id, []).append(item)
    hosts = {h.id: h for h in session.exec(select(Host).where(Host.id.in_({r.host_id for r in rems})))}
    parents = {h.id: h for h in session.exec(select(Host).where(Host.id.in_(
        {h.parent_id for h in hosts.values() if h.parent_id})))} if any(h.parent_id for h in hosts.values()) else {}
    hooks = {w.id: w.name for w in session.exec(select(UpdateWebhook).where(
        UpdateWebhook.id.in_({r.webhook_id for r in rems if r.webhook_id})))}
    out = []
    for r in rems:
        lst = items.get(r.id, [])
        relevant = [i for i in lst if i.state != ItemState.OBSOLETE] or lst
        host = hosts[r.host_id]
        out.append(RunSummary(
            id=r.id, host_id=r.host_id, target=wh.target_name(host, parents.get(host.parent_id)), kind=host.kind,
            status=r.status, reason=r.reason, webhook=hooks.get(r.webhook_id), planned_for=r.planned_for,
            window_end=r.window_end, triggered_at=r.triggered_at, finished_at=r.finished_at, created_at=r.created_at,
            created_by=r.created_by, approved_by=r.approved_by, items=len(relevant),
            fixed=sum(1 for i in lst if i.state == ItemState.FIXED),
            open=sum(1 for i in lst if i.state == ItemState.OPEN),
            max_severity=min((i.severity for i in relevant), key=lambda s: Severity.RANK.get(s, 99), default=None),
            kev=any(i.kev for i in relevant), error=r.error,
        ))
    return out


STATUS_GROUPS = {
    "open": S.ACTIVE,
    "approval": (S.PENDING_APPROVAL,),
    "scheduled": (S.SCHEDULED,),
    "in_flight": S.IN_FLIGHT,
    "failed": (S.FAILED, S.PARTIAL),
    "done": S.FINISHED,
}


@router.get("/remediations", response_model=list[RunSummary])
def list_runs(
    session: SessionDep,
    response: Response,
    status_: str | None = Query(None, alias="status", description="open, approval, failed, done or a status"),
    host_id: int | None = None,
    offset: int = 0,
    limit: int = Query(100, ge=1, le=1000),
):
    stmt = select(Remediation)
    if status_:
        stmt = stmt.where(Remediation.status.in_(STATUS_GROUPS.get(status_, (status_,))))
    if host_id is not None:
        ids = [host_id] + list(session.exec(select(Host.id).where(Host.parent_id == host_id)).all())
        stmt = stmt.where(Remediation.host_id.in_(ids))
    response.headers["X-Total-Count"] = str(session.exec(select(func.count()).select_from(stmt.subquery())).one())
    rems = list(session.exec(stmt.order_by(Remediation.id.desc()).offset(offset).limit(limit)).all())
    return _summaries(session, rems)


@router.get("/remediations/summary")
def runs_summary(session: SessionDep) -> dict:
    counts = dict(session.exec(select(Remediation.status, func.count()).where(Remediation.status.in_(S.ACTIVE))
                               .group_by(Remediation.status)).all())
    return {
        "pending_approval": counts.get(S.PENDING_APPROVAL, 0),
        "scheduled": counts.get(S.SCHEDULED, 0),
        "in_flight": sum(counts.get(s, 0) for s in S.IN_FLIGHT),
    }


def _detail(session: Session, rem: Remediation) -> RunDetail:
    summary = _summaries(session, [rem])[0]
    host = session.get(Host, rem.host_id)
    w = session.get(UpdateWebhook, rem.webhook_id) if rem.webhook_id else None
    policy = session.get(UpdatePolicy, rem.host_id)
    window = planner.window_of(session, policy)
    items = planner.items_of(session, rem)
    events = session.exec(select(RemediationEvent).where(RemediationEvent.remediation_id == rem.id)
                          .order_by(RemediationEvent.id)).all()
    return RunDetail(
        **summary.model_dump(), parent_id=host.parent_id, webhook_id=rem.webhook_id,
        uses_callback=bool(w and w.use_callback), approved_at=rem.approved_at,
        prescan_requested_at=rem.prescan_requested_at, request_excerpt=rem.request_excerpt,
        http_status=rem.http_status, response_excerpt=rem.response_excerpt, callback_at=rem.callback_at,
        callback_status=rem.callback_status, callback_message=rem.callback_message, external_url=rem.external_url,
        scan_requested_at=rem.scan_requested_at, deadline_at=rem.deadline_at, verified_scan_id=rem.verified_scan_id,
        timezone=window.timezone if window else get_settings().timezone,
        item_list=[ItemOut(**i.model_dump(include=set(ItemOut.model_fields))) for i in items],
        events=[EventOut(at=e.at, kind=e.kind, message=e.message, user=e.user) for e in events],
    )


@router.get("/remediations/{rem_id}", response_model=RunDetail)
def get_run(rem_id: int, session: SessionDep):
    return _detail(session, _get(session, Remediation, rem_id, "Update-Lauf"))


def _action(session: Session, rem_id: int, fn, *args) -> RunDetail:
    rem = _get(session, Remediation, rem_id, "Update-Lauf")
    try:
        fn(session, rem, *args)
    except planner.PlanError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    session.commit()
    return _detail(session, rem)


@router.post("/remediations/{rem_id}/approve", response_model=RunDetail, dependencies=Admin)
def approve_run(rem_id: int, session: SessionDep, user: AdminUser):
    return _action(session, rem_id, planner.approve, user.username)


@router.post("/remediations/{rem_id}/cancel", response_model=RunDetail, dependencies=Admin)
def cancel_run(rem_id: int, session: SessionDep, user: AdminUser):
    return _action(session, rem_id, planner.cancel, user.username)


class StartRequest(BaseModel):
    cves: list[str] | None = Field(default=None, description="only these CVEs (default: all with a fix)")
    when: Literal["now", "window"] = "window"


def _start(session: Session, host: Host, body: StartRequest, user: str) -> RunDetail:
    rows = planner.fixable_findings(session, host.id, body.cves)
    if not rows:
        raise HTTPException(status.HTTP_409_CONFLICT, "Keine Lücken mit verfügbarem Fix")
    try:
        rem = planner.plan(session, host, rows, "manual", user=user, when=body.when)
    except planner.PlanError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    session.commit()
    return _detail(session, rem)


@router.post("/remediations/{rem_id}/retry", response_model=RunDetail, dependencies=Admin)
def retry_run(rem_id: int, body: StartRequest, session: SessionDep, user: AdminUser):
    """New manual run for what this run did not fix."""
    rem = _get(session, Remediation, rem_id, "Update-Lauf")
    if rem.status not in (S.FAILED, S.PARTIAL, S.CANCELLED):
        raise HTTPException(status.HTTP_409_CONFLICT, "Nur fehlgeschlagene oder abgebrochene Läufe")
    cves = sorted({i.cve_id for i in planner.items_of(session, rem, (ItemState.OPEN, ItemState.NOT_FIXED))})
    return _start(session, _get(session, Host, rem.host_id, "Host"), StartRequest(cves=cves, when=body.when),
                  user.username)


@router.post("/hosts/{host_id}/remediations", response_model=RunDetail, status_code=201, dependencies=Admin)
def start_run(host_id: int, body: StartRequest, session: SessionDep, user: AdminUser):
    return _start(session, _get(session, Host, host_id, "Host"), body, user.username)


@router.post("/hosts/{host_id}/request-scan", dependencies=Admin)
def request_scan(host_id: int, session: SessionDep, user: AdminUser) -> dict:
    """The agent scans at its next poll (every 5 minutes, agent >= 0.4.0)."""
    host = _get(session, Host, host_id, "Host")
    machine = planner.request_scan(session, host, f"Angefordert von {user.username}")
    session.commit()
    return {"host_id": machine.id, "scan_requested_at": machine.scan_requested_at}


# =========================================================================== callback (pipeline)


class CallbackIn(BaseModel):
    status: Literal["running", "success", "failed"]
    message: str | None = Field(default=None, max_length=4000)
    url: str | None = Field(default=None, max_length=1024, description="link to the pipeline/job")


@callback_router.post("/remediations/{rem_id}/callback")
def run_callback(rem_id: int, body: CallbackIn, session: SessionDep,
                 authorization: str | None = Header(default=None)) -> dict:
    """Called by the pipeline/playbook with the token it got in the webhook (Bearer lhr_…)."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    rem = session.get(Remediation, rem_id)
    if rem is None or not token or not rem.callback_token_hash or \
            planner.hash_token(token) != rem.callback_token_hash:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Ungültiges Token", headers={"WWW-Authenticate": "Bearer"})
    try:
        planner.callback(session, rem, body.status, body.message, body.url)
    except planner.PlanError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    session.commit()
    return {"id": rem.id, "status": rem.status}


# =========================================================================== policy per host/container


class PolicyIn(BaseModel):
    mode: str = PolicyMode.OFF
    webhook_id: int | None = None
    window_id: int | None = None
    variables: dict[str, str | None] = Field(default_factory=dict, description="secret: empty = keep")
    min_severity: str = "high"
    include_kev: bool = True
    kev_outside_window: bool = False
    prescan_minutes: int = Field(default=60, ge=0, le=1440)


class PolicyOut(BaseModel):
    host_id: int
    kind: str
    mode: str
    webhook_id: int | None
    window_id: int | None
    variables: dict[str, str | None]
    secret_set: list[str]
    min_severity: str
    include_kev: bool
    kev_outside_window: bool
    prescan_minutes: int
    updated_at: datetime | None
    updated_by: str | None
    timezone: str
    next_window: Occurrence | None
    fixable: int  # findings with a fix
    eligible: int  # ... of which the policy would plan
    agent_host_id: int
    agent_version: str | None
    agent_poll: bool  # agent can be asked for a scan
    scan_requested_at: datetime | None
    active: list[RunSummary]
    last: RunSummary | None


def _version_tuple(v: str | None) -> tuple:
    try:
        return tuple(int(x) for x in (v or "").split(".")[:3])
    except ValueError:
        return ()


def _policy_out(session: Session, host: Host) -> PolicyOut:
    policy = session.get(UpdatePolicy, host.id)
    p = policy or UpdatePolicy(host_id=host.id)
    w = session.get(UpdateWebhook, p.webhook_id) if p.webhook_id else None
    stored = json.loads(p.variables or "{}")
    secret_names = {d["name"] for d in wh.variable_defs(w) if d.get("secret")} if w else set()
    variables = {k: (None if k in secret_names else v) for k, v in stored.items()}
    window = planner.window_of(session, p)
    nxt = None
    try:
        start, end = next_window(window, utcnow())
        nxt = Occurrence(start=start, end=end) if end else None
    except WindowError:
        pass
    machine = planner.agent_host(session, host)
    scan = session.exec(select(Scan).where(Scan.host_id == machine.id).order_by(Scan.id.desc())).first()
    fixable = planner.fixable_findings(session, host.id)
    active = list(session.exec(select(Remediation).where(Remediation.host_id == host.id,
                                                         Remediation.status.in_(S.ACTIVE))
                               .order_by(Remediation.id)).all())
    last = session.exec(select(Remediation).where(Remediation.host_id == host.id,
                                                  Remediation.status.in_(S.FINISHED))
                        .order_by(Remediation.id.desc())).first()
    return PolicyOut(
        host_id=host.id, kind=host.kind, mode=p.mode, webhook_id=p.webhook_id, window_id=p.window_id,
        variables=variables, secret_set=sorted(k for k in secret_names if stored.get(k)),
        min_severity=p.min_severity, include_kev=p.include_kev, kev_outside_window=p.kev_outside_window,
        prescan_minutes=p.prescan_minutes, updated_at=policy.updated_at if policy else None,
        updated_by=policy.updated_by if policy else None,
        timezone=window.timezone if window else get_settings().timezone, next_window=nxt,
        fixable=len(fixable),
        eligible=sum(1 for f, kev in fixable if planner.meets(f.severity, kev, p.min_severity, p.include_kev)),
        agent_host_id=machine.id, agent_version=scan.agent_version if scan else None,
        agent_poll=_version_tuple(scan.agent_version if scan else None) >= POLL_AGENT_VERSION,
        scan_requested_at=machine.scan_requested_at,
        active=_summaries(session, active), last=(_summaries(session, [last])[0] if last else None),
    )


@router.get("/hosts/{host_id}/update-policy", response_model=PolicyOut)
def get_policy(host_id: int, session: SessionDep):
    return _policy_out(session, _get(session, Host, host_id, "Host"))


@router.put("/hosts/{host_id}/update-policy", response_model=PolicyOut, dependencies=Admin)
def put_policy(host_id: int, body: PolicyIn, session: SessionDep, user: AdminUser):
    host = _get(session, Host, host_id, "Host")
    if body.mode not in PolicyMode.ALL:
        raise _bad("Modus muss off, approval oder auto sein")
    if body.min_severity not in Severity.ORDER[:4]:
        raise _bad("Schwelle muss critical, high, medium oder low sein")
    w = _get(session, UpdateWebhook, body.webhook_id, "Webhook") if body.webhook_id else None
    if body.window_id:
        _get(session, MaintenanceWindow, body.window_id, "Wartungsfenster")
    if body.mode != PolicyMode.OFF and w is None:
        raise _bad("Für automatische Updates muss ein Webhook gewählt sein")
    policy = session.get(UpdatePolicy, host.id) or UpdatePolicy(host_id=host.id)
    old = json.loads(policy.variables or "{}")
    values: dict[str, str] = {}
    for d in wh.variable_defs(w) if w else []:
        name, given = d["name"], body.variables.get(d["name"])
        if d.get("secret"):
            if given:
                values[name] = crypto.encrypt(given)
            elif old.get(name) and policy.webhook_id == body.webhook_id:
                values[name] = old[name]
        elif given not in (None, ""):
            values[name] = given
        if d.get("required") and not values.get(name) and not d.get("default"):
            raise _bad(f"Variable „{d.get('label') or name}“ fehlt")
    policy.mode, policy.webhook_id, policy.window_id = body.mode, body.webhook_id, body.window_id
    policy.variables = json.dumps(values)
    policy.min_severity, policy.include_kev = body.min_severity, body.include_kev
    policy.kev_outside_window, policy.prescan_minutes = body.kev_outside_window, body.prescan_minutes
    policy.updated_at, policy.updated_by = utcnow(), user.username
    session.add(policy)
    # an open run follows the new webhook
    run = planner.open_run(session, host.id)
    if run is not None and body.webhook_id and run.webhook_id != body.webhook_id:
        run.webhook_id = body.webhook_id
        session.add(run)
    session.flush()
    planner.plan_auto(session, host)
    session.commit()
    return _policy_out(session, host)


# =========================================================================== notifications


class NotifyIn(BaseModel):
    enabled: bool = True
    recipients: list[str] = Field(default_factory=list, max_length=100)
    planned_threshold: Literal["critical", "critical_kev", "high", "high_kev"] = "critical_kev"


class NotifyOut(NotifyIn):
    smtp_configured: bool
    mail_from: str
    thresholds: dict[str, str]


def _notify_out(session: Session) -> NotifyOut:
    return NotifyOut(**appsettings.notify_settings(session), smtp_configured=mail.configured(),
                     mail_from=get_settings().mail_from, thresholds=notify.THRESHOLD_LABELS)


@router.get("/notifications", response_model=NotifyOut)
def get_notifications(session: SessionDep):
    return _notify_out(session)


@router.put("/notifications", response_model=NotifyOut, dependencies=Admin)
def put_notifications(body: NotifyIn, session: SessionDep, user: AdminUser):
    recipients = []
    for r in body.recipients:
        r = r.strip()
        if not r:
            continue
        if not EMAIL.match(r):
            raise _bad(f"„{r}“ ist keine gültige E-Mail-Adresse")
        if r.lower() not in {x.lower() for x in recipients}:
            recipients.append(r)
    appsettings.put(session, appsettings.NOTIFY, {"enabled": body.enabled, "recipients": recipients,
                                                  "planned_threshold": body.planned_threshold}, user.username)
    session.commit()
    return _notify_out(session)


@router.post("/notifications/test", dependencies=Admin)
def test_notification(session: SessionDep, user: AdminUser) -> dict:
    """Sends a test mail to the recipient list right away (errors are shown)."""
    to = appsettings.notify_settings(session)["recipients"]
    if not to:
        raise _bad("Keine Empfänger eingetragen")
    if not mail.configured() and mail.deliver is None:
        raise _bad("Kein SMTP-Server konfiguriert (LIGHTHOUSE_SMTP_HOST)")
    msg = mail.build(to, "[Lighthouse] Testnachricht",
                     f"Diese Testnachricht hat {user.display_name or user.username} in Lighthouse ausgelöst.\n"
                     "Benachrichtigungen über geplante Updates kommen an diese Adressen.\n")
    try:
        mail.send_now(msg)
    except Exception as exc:  # noqa: BLE001  (SMTP errors of any kind are shown to the admin)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Versand fehlgeschlagen: {exc}") from exc
    return {"sent_to": to}

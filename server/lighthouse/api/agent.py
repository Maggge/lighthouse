"""Endpoints used by the scan agent."""

import json
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Request, status
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlmodel import select

from ..config import get_settings
from ..models import EnrollmentHost, EnrollmentToken, Host, HostKind, NetworkScanConfig, utcnow
from ..schemas.report import ScanReport
from ..security import AgentHostDep, EnrollmentDep, SessionDep, find_install_token, hash_token, new_token
from ..services import installer
from ..services.ingest import ingest_report
from .gzip_route import GzipRoute

router = APIRouter(prefix="/api/v1/agent", tags=["agent"], route_class=GzipRoute)


class RegisterRequest(BaseModel):
    machine_id: str = Field(min_length=8, max_length=64)
    hostname: str | None = Field(default=None, max_length=255)


class RegisterResponse(BaseModel):
    host_id: int
    token: str


class ScanResponse(BaseModel):
    scan_id: int
    host_id: int
    change_count: int
    changes: dict[str, dict[str, int]]


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(body: RegisterRequest, session: SessionDep, install_token: EnrollmentDep) -> RegisterResponse:
    """Register a host by its machine-id. Returns the per-host token exactly once.

    X-Enrollment-Key is the global enrollment key or an install token from the web UI."""
    host = session.exec(select(Host).where(Host.machine_id == body.machine_id)).first()
    if host is not None and host.token_hash and not host.token_revoked:
        if install_token is not None:  # shown in the "Host hinzufügen" dialog
            install_token.rejected_host_id = host.id
            install_token.rejected_at = utcnow()
            session.add(install_token)
            session.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Host already registered. Revoke its token via the admin API to re-register.",
        )
    if host is None:
        host = Host(kind=HostKind.HOST, machine_id=body.machine_id, hostname=body.hostname)
        session.add(host)

    token = new_token()
    host.token_hash = hash_token(token)
    host.token_created_at = utcnow()
    host.token_revoked = False
    session.flush()
    if install_token is not None:
        install_token.use_count += 1
        if install_token.rejected_host_id == host.id:  # earlier conflict is resolved now
            install_token.rejected_host_id = install_token.rejected_at = None
        _link(session, install_token, host, registered=True)
    session.commit()
    session.refresh(host)
    return RegisterResponse(host_id=host.id, token=token)


def _link(session, token: EnrollmentToken, host: Host, registered: bool) -> None:
    """Remember that the host used the install token (shown in the "Host hinzufügen" dialog)."""
    link = session.exec(
        select(EnrollmentHost).where(EnrollmentHost.token_id == token.id, EnrollmentHost.host_id == host.id)
    ).first()
    if link is None:
        session.add(EnrollmentHost(token_id=token.id, host_id=host.id, registered=registered))
    elif registered and not link.registered:
        link.registered = True
        session.add(link)
    token.last_used_at = utcnow()
    session.add(token)


@router.post("/scan", response_model=ScanResponse)
def submit_scan(
    report: ScanReport,
    host: AgentHostDep,
    session: SessionDep,
    x_enrollment_key: Annotated[str | None, Header()] = None,
) -> ScanResponse:
    if report.host.machine_id and report.host.machine_id != host.machine_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "machine_id does not match the token's host")
    # Serialize concurrent scans of the same host (row lock on MariaDB, no-op on SQLite).
    host = session.exec(select(Host).where(Host.id == host.id).with_for_update()).one()
    # Installer re-run on an already registered host: link it to the install token so the
    # "Host hinzufügen" dialog shows it too.
    install_token = find_install_token(session, x_enrollment_key)
    if install_token is not None:
        _link(session, install_token, host, registered=False)
    scan, summary = ingest_report(session, host, report)
    session.commit()
    return ScanResponse(scan_id=scan.id, host_id=host.id, change_count=scan.change_count, changes=summary)


@router.get("/install.sh", response_class=PlainTextResponse, include_in_schema=True)
def install_script(request: Request) -> PlainTextResponse:
    """Installer for the agent (public). Usage on the new host:

        curl -fsSL <server>/api/v1/agent/install.sh | sudo sh -s -- <INSTALL_TOKEN>

    Without a token it only installs/updates the agent (already registered hosts)."""
    return PlainTextResponse(installer.render_install_script(installer.server_url(request)),
                             media_type="text/x-shellscript")


@router.get("/lighthouse_agent.py", response_class=PlainTextResponse)
def agent_source() -> Response:
    """The agent itself (public, no secrets inside). Exactly the bytes of the published checksum."""
    return Response(installer.agent_bytes(), media_type="text/x-python; charset=utf-8")


def _agent_release() -> dict | None:
    return installer.agent_release() if get_settings().agent_auto_update else None


@router.get("/config")
def agent_config(host: AgentHostDep, session: SessionDep) -> dict:
    """Settings for the agent made in the web interface (fetched at the start of every run)."""
    cfg = session.get(NetworkScanConfig, host.id)
    return {
        "agent": _agent_release(),
        "network_scan": {
            "enabled": bool(cfg and cfg.enabled),
            "subnets": json.loads(cfg.subnets) if cfg else [],
            "ports": json.loads(cfg.ports) if cfg else [],
        },
    }


@router.get("/poll")
def agent_poll(host: AgentHostDep) -> dict:
    """Cheap check every few minutes (agent --poll): does Lighthouse want a scan right now?
    (Verification after an update, "Jetzt scannen".) Also the agent version to update to.
    Changes nothing."""
    return {"scan": host.scan_requested_at is not None, "reason": host.scan_request_reason,
            "agent": _agent_release()}

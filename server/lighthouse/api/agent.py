"""Endpoints used by the scan agent."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlmodel import select

from ..models import Host, HostKind, utcnow
from ..schemas.report import ScanReport
from ..security import AgentHostDep, SessionDep, hash_token, new_token, require_enrollment_key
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
    dependencies=[Depends(require_enrollment_key)],
)
def register(body: RegisterRequest, session: SessionDep) -> RegisterResponse:
    """Register a host by its machine-id. Returns the per-host token exactly once."""
    host = session.exec(select(Host).where(Host.machine_id == body.machine_id)).first()
    if host is not None and host.token_hash and not host.token_revoked:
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
    session.commit()
    session.refresh(host)
    return RegisterResponse(host_id=host.id, token=token)


@router.post("/scan", response_model=ScanResponse)
def submit_scan(report: ScanReport, host: AgentHostDep, session: SessionDep) -> ScanResponse:
    if report.host.machine_id and report.host.machine_id != host.machine_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "machine_id does not match the token's host")
    # Serialize concurrent scans of the same host (row lock on MariaDB, no-op on SQLite).
    host = session.exec(select(Host).where(Host.id == host.id).with_for_update()).one()
    scan, summary = ingest_report(session, host, report)
    session.commit()
    return ScanResponse(scan_id=scan.id, host_id=host.id, change_count=scan.change_count, changes=summary)

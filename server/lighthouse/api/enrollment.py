"""Install tokens for the "Host hinzufügen" dialog (admins only)."""

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlmodel import func, select

from ..models import EnrollmentHost, EnrollmentToken, Host, Package, Scan, as_utc, utcnow
from ..security import AdminUser, SessionDep, hash_token, new_install_token, require_admin
from ..services import installer

router = APIRouter(prefix="/api/v1/enrollment-tokens", tags=["enrollment"], dependencies=[Depends(require_admin)])


class TokenCreate(BaseModel):
    valid_hours: int = Field(default=24, ge=1, le=24 * 30)


class EnrolledHost(BaseModel):
    host_id: int
    hostname: str | None
    os_pretty_name: str | None
    # new: registered with this token; existing: installer re-run on a known host
    new: bool
    first_seen: datetime
    last_scan_at: datetime | None
    package_count: int
    container_count: int


class RejectedHost(BaseModel):
    host_id: int
    hostname: str | None
    rejected_at: datetime


class TokenStatus(BaseModel):
    id: int
    created_at: datetime
    expires_at: datetime
    revoked: bool
    expired: bool
    use_count: int
    hosts: list[EnrolledHost]
    rejected: RejectedHost | None


class TokenCreated(TokenStatus):
    token: str  # shown once
    install_url: str
    commands: dict[str, str]  # curl / wget


def _get(session, token_id: int) -> EnrollmentToken:
    token = session.get(EnrollmentToken, token_id)
    if token is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Token nicht gefunden")
    return token


def _status(session, token: EnrollmentToken) -> TokenStatus:
    rows = session.exec(
        select(Host, EnrollmentHost.registered)
        .join(EnrollmentHost, EnrollmentHost.host_id == Host.id)
        .where(EnrollmentHost.token_id == token.id)
        .order_by(EnrollmentHost.id)
    ).all()
    hosts = [h for h, _ in rows]
    registered = {h.id: r for h, r in rows}
    ids = [h.id for h in hosts]
    packages, containers, scans = {}, {}, {}
    if ids:
        packages = dict(session.exec(
            select(Package.host_id, func.count()).where(Package.host_id.in_(ids)).group_by(Package.host_id)
        ).all())
        containers = dict(session.exec(
            select(Host.parent_id, func.count()).where(Host.parent_id.in_(ids), Host.is_active)
            .group_by(Host.parent_id)
        ).all())
        scan_ids = [h.last_scan_id for h in hosts if h.last_scan_id]
        if scan_ids:
            scans = dict(session.exec(select(Scan.host_id, Scan.received_at).where(Scan.id.in_(scan_ids))).all())
    rejected = None
    if token.rejected_host_id:
        host = session.get(Host, token.rejected_host_id)
        if host is not None:
            rejected = RejectedHost(host_id=host.id, hostname=host.hostname, rejected_at=token.rejected_at)
    return TokenStatus(
        id=token.id, created_at=token.created_at, expires_at=token.expires_at, revoked=token.revoked,
        expired=as_utc(token.expires_at) <= utcnow(), use_count=token.use_count, rejected=rejected,
        hosts=[EnrolledHost(
            host_id=h.id, hostname=h.hostname, os_pretty_name=h.os_pretty_name,
            new=registered[h.id], first_seen=h.first_seen,
            last_scan_at=scans.get(h.id), package_count=packages.get(h.id, 0),
            container_count=containers.get(h.id, 0),
        ) for h in hosts],
    )


@router.post("", response_model=TokenCreated, status_code=status.HTTP_201_CREATED)
def create_token(body: TokenCreate, request: Request, session: SessionDep, user: AdminUser):
    """New install token. The clear-text token and the install command are returned only now."""
    base_url = installer.server_url(request)
    try:
        installer.render_install_script(base_url)  # fail here, not on the new host
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(exc)) from exc
    clear = new_install_token()
    token = EnrollmentToken(
        token_hash=hash_token(clear), created_by_id=user.id,
        expires_at=utcnow() + timedelta(hours=body.valid_hours),
    )
    session.add(token)
    session.commit()
    session.refresh(token)
    return TokenCreated(
        **_status(session, token).model_dump(), token=clear,
        install_url=f"{base_url}/api/v1/agent/install.sh", commands=installer.install_command(base_url, clear),
    )


@router.get("/{token_id}", response_model=TokenStatus)
def token_status(token_id: int, session: SessionDep):
    """Hosts registered with this token so far (polled by the dialog)."""
    return _status(session, _get(session, token_id))


@router.delete("/{token_id}", response_model=TokenStatus)
def revoke_token(token_id: int, session: SessionDep):
    """Revoke: the install command stops working. Registered hosts are not affected."""
    token = _get(session, token_id)
    token.revoked = True
    session.add(token)
    session.commit()
    session.refresh(token)
    return _status(session, token)

import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session, select

from .config import get_settings
from .db import get_session
from .models import Host, HostKind

bearer = HTTPBearer(auto_error=False)
SessionDep = Annotated[Session, Depends(get_session)]


def new_token() -> str:
    return "lh_" + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _unauthorized(detail: str = "Invalid or missing token") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


def require_enrollment_key(x_enrollment_key: Annotated[str | None, Header()] = None) -> None:
    if not x_enrollment_key or not hmac.compare_digest(x_enrollment_key, get_settings().enrollment_key):
        raise _unauthorized("Invalid enrollment key")


def require_admin(creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> None:
    if creds is None or not hmac.compare_digest(creds.credentials, get_settings().admin_token):
        raise _unauthorized()


def current_agent_host(
    session: SessionDep,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Host:
    if creds is None:
        raise _unauthorized()
    host = session.exec(
        select(Host).where(Host.token_hash == hash_token(creds.credentials), Host.kind == HostKind.HOST)
    ).first()
    if host is None or host.token_revoked:
        raise _unauthorized()
    return host


AgentHostDep = Annotated[Host, Depends(current_agent_host)]

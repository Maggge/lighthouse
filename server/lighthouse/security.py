import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session, select

from .config import get_settings
from .db import get_session
from .models import AuthSource, EnrollmentToken, Host, HostKind, Role, User, as_utc, utcnow
from .services import auth

bearer = HTTPBearer(auto_error=False)
SessionDep = Annotated[Session, Depends(get_session)]


def new_token() -> str:
    return "lh_" + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _unauthorized(detail: str = "Invalid or missing token") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


INSTALL_TOKEN_PREFIX = "lhe_"


def new_install_token() -> str:
    return INSTALL_TOKEN_PREFIX + secrets.token_urlsafe(24)


def find_install_token(session: Session, key: str | None) -> EnrollmentToken | None:
    """Valid (not expired, not revoked) install token for this key, else None."""
    if not key or not key.startswith(INSTALL_TOKEN_PREFIX):
        return None
    token = session.exec(select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_token(key))).first()
    if token is None or token.revoked or as_utc(token.expires_at) <= utcnow():
        return None
    return token


def enrollment_auth(
    session: SessionDep, x_enrollment_key: Annotated[str | None, Header()] = None
) -> EnrollmentToken | None:
    """Accepts the global LIGHTHOUSE_ENROLLMENT_KEY (returns None) or an install token."""
    if not x_enrollment_key:
        raise _unauthorized("Enrollment key missing")
    global_key = get_settings().enrollment_key
    if global_key and hmac.compare_digest(x_enrollment_key, global_key):
        return None
    token = find_install_token(session, x_enrollment_key)
    if token is None:
        raise _unauthorized("Invalid or expired enrollment key")
    return token


EnrollmentDep = Annotated[EnrollmentToken | None, Depends(enrollment_auth)]


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Sent by the web interface on every request. A cross-site form or <img> cannot set custom
# headers, and cross-site fetch() with one needs a CORS preflight the server never allows.
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "lighthouse"


def _api_token_user() -> User:
    """Stand-in user for requests with LIGHTHOUSE_ADMIN_TOKEN (scripts, curl)."""
    return User(id=None, username="api-token", display_name="API-Token", role=Role.ADMIN,
                auth_source=AuthSource.LOCAL)


def current_user(
    request: Request,
    session: SessionDep,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    """Logged-in user from the session cookie, or the admin token as Bearer header."""
    settings = get_settings()
    if creds is not None:
        if settings.admin_token and hmac.compare_digest(creds.credentials, settings.admin_token):
            return _api_token_user()
        raise _unauthorized()
    token = request.cookies.get(auth.SESSION_COOKIE)
    found = auth.lookup_session(session, token, settings) if token else None
    if found is None:
        raise _unauthorized("Nicht angemeldet")
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"{CSRF_HEADER} header missing")
    user, user_session = found
    request.state.user_session = user_session
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def require_user(user: CurrentUser) -> User:
    """Any logged-in user (read access)."""
    return user


def require_admin(user: CurrentUser) -> User:
    if user.role != Role.ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Nur für Administratoren")
    return user


AdminUser = Annotated[User, Depends(require_admin)]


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

"""Login/logout for the web interface: local users and Microsoft Entra ID (OIDC)."""

import base64
import json
import logging
import re
import secrets
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlmodel import func, select

from ..config import Settings, get_settings
from ..models import AuthSource, User, utcnow
from ..schemas.api import UserRead
from ..security import CSRF_HEADER, CSRF_VALUE, CurrentUser, SessionDep
from ..services import auth, entra

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

OIDC_COOKIE = "lighthouse_oidc"
# The callback lives at <base>/api/v1/auth/entra/callback; the UI at <base>/ui/. A relative
# redirect keeps working behind a reverse proxy with a path prefix.
UI_FROM_CALLBACK = "../../../../ui/"
_SAFE_NEXT = re.compile(r"^/[A-Za-z0-9/_.,:=&?%+~-]*$")


def require_csrf_header(x_requested_with: Annotated[str | None, Header()] = None) -> None:
    if x_requested_with != CSRF_VALUE:
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"{CSRF_HEADER} header missing")


class AuthConfig(BaseModel):
    local_login: bool
    entra: bool
    # no user exists yet: the login page explains how to create the first admin
    setup_required: bool


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=auth.PASSWORD_MAX_LENGTH)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=auth.PASSWORD_MAX_LENGTH)
    new_password: str = Field(max_length=auth.PASSWORD_MAX_LENGTH)


class Me(UserRead):
    auth_method: str | None = None  # local | entra | token


def _secure(request: Request, settings: Settings) -> bool:
    return settings.cookie_secure if settings.cookie_secure is not None else request.url.scheme == "https"


def _set_session_cookie(response: Response, request: Request, token: str, settings: Settings) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE, token, max_age=settings.session_max_hours * 3600, path="/",
        httponly=True, samesite="lax", secure=_secure(request, settings),
    )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/config", response_model=AuthConfig)
def auth_config(session: SessionDep):
    """Public: which login methods the login page offers."""
    settings = get_settings()
    users = session.exec(select(func.count()).select_from(User)).one()
    return AuthConfig(local_login=settings.local_login, entra=settings.entra_enabled, setup_required=users == 0)


@router.post("/login", response_model=Me, dependencies=[Depends(require_csrf_header)])
def login(body: LoginRequest, request: Request, response: Response, session: SessionDep):
    settings = get_settings()
    if not settings.local_login:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Die Anmeldung mit Passwort ist deaktiviert.")
    username = auth.normalize_username(body.username)
    ip = _client_ip(request)
    if auth.login_throttle.blocked(username, ip):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            "Zu viele fehlgeschlagene Anmeldungen. Bitte in einigen Minuten erneut versuchen.")
    user = auth.authenticate_local(session, username, body.password)
    if user is None:
        auth.login_throttle.failed(username, ip)
        log.info("failed login for %r from %s", username, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Benutzername oder Passwort falsch.")
    auth.login_throttle.succeeded(username)
    token = auth.create_session(session, user, AuthSource.LOCAL, settings, ip, request.headers.get("user-agent"))
    _set_session_cookie(response, request, token, settings)
    return Me.model_validate(user, from_attributes=True).model_copy(update={"auth_method": AuthSource.LOCAL})


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_csrf_header)])
def logout(request: Request, session: SessionDep):
    token = request.cookies.get(auth.SESSION_COOKIE)
    if token:
        auth.end_session(session, token)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@router.get("/me", response_model=Me)
def me(user: CurrentUser, request: Request):
    user_session = getattr(request.state, "user_session", None)
    method = user_session.auth_method if user_session else "token"
    return Me.model_validate(user, from_attributes=True).model_copy(update={"auth_method": method})


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChange, user: CurrentUser, request: Request, session: SessionDep):
    """Change the own password (local users). Other sessions of the user are logged out."""
    user_session = getattr(request.state, "user_session", None)
    if user_session is None or user.auth_source != AuthSource.LOCAL:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Nur lokale Benutzer haben ein Passwort.")
    if not auth.verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Das aktuelle Passwort ist falsch.")
    problem = auth.password_problem(body.new_password, user.username)
    if problem:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, problem)
    user.password_hash = auth.hash_password(body.new_password)
    user.password_changed_at = utcnow()
    session.add(user)
    auth.end_user_sessions(session, user.id, keep_token_hash=user_session.token_hash)
    session.commit()


# ---------------------------------------------------------------------------- Entra ID


def _redirect_uri(request: Request, settings: Settings) -> str:
    if settings.public_url:
        return settings.public_url.rstrip("/") + "/api/v1/auth/entra/callback"
    return str(request.url_for("entra_callback"))


def _ui_redirect(next_path: str = "/", error: str | None = None) -> RedirectResponse:
    query = "?" + urlencode({"login_error": error}) if error else ""
    return RedirectResponse(f"{UI_FROM_CALLBACK}{query}#{next_path}", status_code=status.HTTP_303_SEE_OTHER)


def _require_entra(settings: Settings) -> entra.EntraClient:
    if not settings.entra_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Entra-Anmeldung ist nicht konfiguriert.")
    return entra.get_client(settings)


@router.get("/entra/login", include_in_schema=False)
def entra_login(request: Request, next: Annotated[str, Query(max_length=500)] = "/"):
    """Start the SSO login: redirect to Microsoft."""
    settings = get_settings()
    client = _require_entra(settings)
    try:
        login_request = client.login_request(_redirect_uri(request, settings))
    except entra.EntraError as exc:
        log.error("Entra login: %s", exc)
        return _ui_redirect(error=str(exc))
    flow = {
        "state": login_request.state, "nonce": login_request.nonce, "verifier": login_request.verifier,
        "next": next if _SAFE_NEXT.match(next) and not next.startswith("//") else "/",
    }
    response = RedirectResponse(login_request.url, status_code=status.HTTP_303_SEE_OTHER)
    # Lax: the cookie is sent along when Microsoft redirects the browser back (top-level GET)
    response.set_cookie(
        OIDC_COOKIE, base64.urlsafe_b64encode(json.dumps(flow).encode()).decode(), max_age=600,
        path="/", httponly=True, samesite="lax", secure=_secure(request, settings),
    )
    return response


@router.get("/entra/callback", name="entra_callback", include_in_schema=False)
def entra_callback(
    request: Request,
    session: SessionDep,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
):
    settings = get_settings()
    client = _require_entra(settings)
    try:
        flow = json.loads(base64.urlsafe_b64decode(request.cookies.get(OIDC_COOKIE, "")))
        next_path = flow["next"]
    except (ValueError, KeyError, TypeError):
        flow, next_path = None, "/"

    def fail(message: str) -> RedirectResponse:
        response = _ui_redirect(next_path, message)
        response.delete_cookie(OIDC_COOKIE, path="/")
        return response

    if error:
        log.warning("Entra login error %s: %s", error, error_description)
        first_line = (error_description or "").splitlines()[0] if error_description else ""
        return fail(f"Microsoft-Anmeldung abgebrochen: {first_line or error}")
    if flow is None:
        return fail("Anmeldung abgelaufen oder Cookies blockiert. Bitte erneut versuchen.")
    if not code or not state or not secrets.compare_digest(state, str(flow.get("state", ""))):
        return fail("Ungültige Antwort von Microsoft (state). Bitte erneut versuchen.")
    try:
        claims = client.redeem_code(code, _redirect_uri(request, settings), flow["verifier"], flow["nonce"])
    except entra.EntraError as exc:
        log.error("Entra login failed: %s", exc)
        return fail(str(exc))
    try:
        user = auth.entra_user(session, claims, settings)
    except auth.LoginRefused as exc:
        session.rollback()
        log.info("Entra login refused for %s: %s", claims.get("preferred_username"), exc)
        return fail(str(exc))
    token = auth.create_session(session, user, AuthSource.ENTRA, settings, _client_ip(request),
                                request.headers.get("user-agent"))
    response = _ui_redirect(next_path)
    response.delete_cookie(OIDC_COOKIE, path="/")
    _set_session_cookie(response, request, token, settings)
    return response

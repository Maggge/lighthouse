"""User management (admins only)."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlmodel import func, select

from ..models import AuthSource, Role, User, UserSession, utcnow
from ..schemas.api import UserRead
from ..security import AdminUser, SessionDep, require_admin
from ..services import auth

router = APIRouter(prefix="/api/v1/users", tags=["users"], dependencies=[Depends(require_admin)])

RoleName = Literal["admin", "viewer"]
EMAIL_PATTERN = r"^([^@\s]+@[^@\s]+)?$"  # empty = none


class UserCreate(BaseModel):
    # local: free login name; entra: the UPN (e.g. max.muster@example.org) the user signs in with
    username: str = Field(min_length=1, max_length=255)
    auth_source: Literal["local", "entra"] = "local"
    display_name: str | None = Field(default=None, max_length=255)
    email: str | None = Field(default=None, max_length=255, pattern=EMAIL_PATTERN)
    role: RoleName = Role.VIEWER
    password: str | None = Field(default=None, max_length=auth.PASSWORD_MAX_LENGTH)


class UserUpdate(BaseModel):
    display_name: str | None = Field(default=None, max_length=255)
    email: str | None = Field(default=None, max_length=255, pattern=EMAIL_PATTERN)
    role: RoleName | None = None
    is_active: bool | None = None
    # local users: set a new password (admin reset); logs the user out everywhere
    password: str | None = Field(default=None, max_length=auth.PASSWORD_MAX_LENGTH)


class UserListItem(UserRead):
    sessions: int = 0


def _get_user(session, user_id: int) -> User:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Benutzer nicht gefunden")
    return user


def _bad_request(message: str) -> HTTPException:
    return HTTPException(status.HTTP_400_BAD_REQUEST, message)


@router.get("", response_model=list[UserListItem])
def list_users(session: SessionDep):
    now = utcnow()
    counts = dict(session.exec(
        select(UserSession.user_id, func.count()).where(UserSession.expires_at > now).group_by(UserSession.user_id)
    ).all())
    users = session.exec(select(User).order_by(User.username)).all()
    return [UserListItem.model_validate(u, from_attributes=True).model_copy(update={"sessions": counts.get(u.id, 0)})
            for u in users]


@router.post("", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, session: SessionDep):
    username = auth.normalize_username(body.username)
    if not auth.USERNAME_RE.match(username):
        raise _bad_request("Benutzername: nur Kleinbuchstaben, Ziffern und . _ @ + - erlaubt.")
    if session.exec(select(User).where(User.username == username)).first() is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Der Benutzer {username} existiert bereits.")
    user = User(username=username, auth_source=body.auth_source, role=body.role,
                display_name=body.display_name or None, email=body.email or None)
    if body.auth_source == AuthSource.LOCAL:
        problem = auth.password_problem(body.password or "", username)
        if problem:
            raise _bad_request(problem)
        user.password_hash = auth.hash_password(body.password)
        user.password_changed_at = utcnow()
    elif body.password:
        raise _bad_request("Entra-Benutzer melden sich über Microsoft an und haben kein Passwort.")
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@router.patch("/{user_id}", response_model=UserRead)
def update_user(user_id: int, body: UserUpdate, session: SessionDep, me: AdminUser):
    user = _get_user(session, user_id)
    changes = body.model_dump(exclude_unset=True)
    loses_admin = (changes.get("role", user.role) != Role.ADMIN or changes.get("is_active", user.is_active) is False)
    if user.role == Role.ADMIN and user.is_active and loses_admin:
        if user.id == me.id:
            raise _bad_request("Du kannst dir selbst die Admin-Rechte nicht entziehen.")
        if auth.other_active_admins(session, user.id) == 0:
            raise _bad_request("Es muss mindestens ein aktiver Admin bleiben.")

    logout = False
    if "password" in changes:
        password = changes.pop("password")
        if password is not None:
            if user.auth_source != AuthSource.LOCAL:
                raise _bad_request("Entra-Benutzer haben kein Passwort.")
            problem = auth.password_problem(password, user.username)
            if problem:
                raise _bad_request(problem)
            user.password_hash = auth.hash_password(password)
            user.password_changed_at = utcnow()
            logout = True
    if changes.get("is_active") is False:
        logout = True
    for key in ("display_name", "email"):  # empty/null clears the field
        if key in changes:
            setattr(user, key, changes[key] or None)
    for key in ("role", "is_active"):
        if changes.get(key) is not None:
            setattr(user, key, changes[key])
    session.add(user)
    if logout and user.id != me.id:
        auth.end_user_sessions(session, user.id)
    session.commit()
    session.refresh(user)
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, session: SessionDep, me: AdminUser):
    user = _get_user(session, user_id)
    if user.id == me.id:
        raise _bad_request("Du kannst dich nicht selbst löschen.")
    if user.role == Role.ADMIN and user.is_active and auth.other_active_admins(session, user.id) == 0:
        raise _bad_request("Es muss mindestens ein aktiver Admin bleiben.")
    auth.end_user_sessions(session, user.id)
    session.delete(user)
    session.commit()


@router.delete("/{user_id}/sessions", status_code=status.HTTP_204_NO_CONTENT)
def end_sessions(user_id: int, session: SessionDep):
    """Log the user out on all devices."""
    _get_user(session, user_id)
    auth.end_user_sessions(session, user_id)
    session.commit()

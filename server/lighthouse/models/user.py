from datetime import datetime

from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class Role:
    ADMIN = "admin"  # everything incl. user management, token revocation, deleting hosts
    VIEWER = "viewer"  # read-only

    ALL = (ADMIN, VIEWER)


class AuthSource:
    LOCAL = "local"  # username + password stored here
    ENTRA = "entra"  # Microsoft Entra ID (OIDC), no local password


class User(SQLModel, table=True):
    # "user" is a reserved word in PostgreSQL and awkward in MariaDB
    __tablename__ = "app_user"
    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    # lower-case; for Entra users the UPN / preferred_username (e.g. max.muster@example.org)
    username: str = Field(max_length=255, unique=True)
    display_name: str | None = Field(default=None, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    role: str = Field(default=Role.VIEWER, max_length=16)
    auth_source: str = Field(default=AuthSource.LOCAL, max_length=16)
    # scrypt$<n>$<r>$<p>$<salt b64>$<hash b64>, only for local users
    password_hash: str | None = Field(default=None, max_length=255)
    # Entra object id (oid claim) + tenant; set on the first SSO login
    entra_oid: str | None = Field(default=None, max_length=64, unique=True)
    entra_tid: str | None = Field(default=None, max_length=64)
    is_active: bool = True
    created_at: datetime = Field(default_factory=utcnow)
    last_login: datetime | None = None
    password_changed_at: datetime | None = None


class UserSession(SQLModel, table=True):
    """Browser login. The cookie holds a random token, the DB only its SHA-256."""

    __tablename__ = "user_session"
    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="app_user.id", ondelete="CASCADE", index=True)
    token_hash: str = Field(max_length=64, unique=True)
    auth_method: str = Field(max_length=16)  # local | entra
    created_at: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(index=True)
    ip_address: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=255)

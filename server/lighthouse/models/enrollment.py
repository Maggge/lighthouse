from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class EnrollmentToken(SQLModel, table=True):
    """Short-lived token for the install command from the "Host hinzufügen" dialog.

    Can be used by any number of hosts until it expires or is revoked. Hosts registered with
    it are listed in enrollment_host, which gives the dialog its live feedback.
    """

    __tablename__ = "enrollment_token"
    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    token_hash: str = Field(max_length=64, unique=True)
    created_by_id: int | None = Field(default=None, foreign_key="app_user.id", ondelete="SET NULL")
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(index=True)
    revoked: bool = False
    use_count: int = 0
    last_used_at: datetime | None = None
    # last registration refused because the machine is already registered (for the dialog)
    rejected_host_id: int | None = None
    rejected_at: datetime | None = None


class EnrollmentHost(SQLModel, table=True):
    """Host that used an install token: registered with it, or the installer ran again on an
    already registered host (registered=False)."""

    __tablename__ = "enrollment_host"
    __table_args__ = table_args(UniqueConstraint("token_id", "host_id", name="uq_enrollment_host"))

    id: int | None = Field(default=None, primary_key=True)
    token_id: int = Field(foreign_key="enrollment_token.id", ondelete="CASCADE", index=True)
    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE", index=True)
    registered: bool
    created_at: datetime = Field(default_factory=utcnow)

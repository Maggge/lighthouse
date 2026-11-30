"""Automatic updates: webhooks that trigger an update (GitLab pipeline, AWX …), maintenance
windows, the per host/container policy and the update runs ("remediations")."""

from datetime import datetime

from sqlalchemy import Index, Text, UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import table_args, utcnow


class RemediationStatus:
    PENDING_APPROVAL = "pending_approval"  # planned, an admin has to approve it
    SCHEDULED = "scheduled"  # waits for its time (maintenance window)
    RUNNING = "running"  # webhook sent, waiting for the callback of the pipeline
    VERIFYING = "verifying"  # waiting for a scan that shows whether the fix arrived
    VERIFIED = "verified"  # all fixed
    PARTIAL = "partial"  # some fixed
    FAILED = "failed"
    OBSOLETE = "obsolete"  # fixed before the run started (e.g. manual update)
    CANCELLED = "cancelled"

    OPEN = (PENDING_APPROVAL, SCHEDULED)  # not triggered yet: new findings are added to it
    IN_FLIGHT = (RUNNING, VERIFYING)
    ACTIVE = OPEN + IN_FLIGHT
    FINISHED = (VERIFIED, PARTIAL, FAILED, OBSOLETE, CANCELLED)


class ItemState:
    OPEN = "open"
    FIXED = "fixed"
    NOT_FIXED = "not_fixed"
    OBSOLETE = "obsolete"  # fixed before the run started


class PolicyMode:
    OFF = "off"  # only manual
    APPROVAL = "approval"  # planned automatically, triggered after approval
    AUTO = "auto"
    ALL = (OFF, APPROVAL, AUTO)


class UpdateWebhook(SQLModel, table=True):
    """HTTP call that starts an update. URL, headers and body are templates ({{ host.fqdn }} …)."""

    __tablename__ = "update_webhook"
    __table_args__ = table_args(UniqueConstraint("name", name="uq_update_webhook_name"))

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    method: str = Field(default="POST", max_length=8)
    url: str = Field(sa_type=Text)
    headers: str = Field(default="[]", sa_type=Text)  # JSON [{name, value, secret}], secret values encrypted
    body_type: str = Field(default="json", max_length=8)  # json | form | none
    body: str = Field(default="", sa_type=Text)
    # JSON [{name, label, secret, required, default}]: values are set per host/container
    variables: str = Field(default="[]", sa_type=Text)
    timeout_s: int = 30
    verify_tls: bool = True
    use_callback: bool = True  # the pipeline reports back when it is done
    settle_minutes: int = 30  # without callback: request the verification scan after this time
    verify_deadline_minutes: int = 120  # after trigger/callback: failed if not verified until then
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=255)


class MaintenanceWindow(SQLModel, table=True):
    """Weekly time slots in which updates may run, e.g. Tue+Thu 22:00-02:00."""

    __tablename__ = "maintenance_window"
    __table_args__ = table_args(UniqueConstraint("name", name="uq_maintenance_window_name"))

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(max_length=128)
    description: str | None = Field(default=None, max_length=1024)
    timezone: str = Field(default="Europe/Vienna", max_length=64)
    slots: str = Field(default="[]", sa_type=Text)  # JSON [{days: [0..6] (Mon=0), start: "22:00", end: "02:00"}]
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=255)


class UpdatePolicy(SQLModel, table=True):
    """Update settings of one host or container."""

    __tablename__ = "update_policy"
    __table_args__ = table_args()

    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE", primary_key=True)
    mode: str = Field(default=PolicyMode.OFF, max_length=16)
    webhook_id: int | None = Field(default=None, foreign_key="update_webhook.id", ondelete="RESTRICT", index=True)
    window_id: int | None = Field(default=None, foreign_key="maintenance_window.id", ondelete="RESTRICT",
                                  index=True)  # None = any time
    variables: str = Field(default="{}", sa_type=Text)  # JSON {name: value}, secret values encrypted
    min_severity: str = Field(default="high", max_length=16)
    include_kev: bool = True  # actively exploited CVEs regardless of their severity
    kev_outside_window: bool = False  # ... and right away instead of in the next window
    prescan_minutes: int = 60  # request a scan this long before the window (detects manual updates)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=255)


class Remediation(SQLModel, table=True):
    """One update run for one host or container."""

    __table_args__ = table_args(Index("ix_remediation_host_status", "host_id", "status"))

    id: int | None = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", ondelete="CASCADE")
    webhook_id: int | None = Field(default=None, foreign_key="update_webhook.id", ondelete="SET NULL")
    reason: str = Field(default="auto", max_length=16)  # auto | manual
    status: str = Field(default=RemediationStatus.SCHEDULED, max_length=24, index=True)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=255)
    approved_at: datetime | None = None
    approved_by: str | None = Field(default=None, max_length=255)
    planned_for: datetime = Field(default_factory=utcnow)
    window_end: datetime | None = None  # None = no window
    prescan_requested_at: datetime | None = None
    triggered_at: datetime | None = None
    request_excerpt: str | None = Field(default=None, sa_type=Text)  # secrets masked
    http_status: int | None = None
    response_excerpt: str | None = Field(default=None, sa_type=Text)
    callback_token_hash: str | None = Field(default=None, max_length=64, index=True)
    callback_at: datetime | None = None
    callback_status: str | None = Field(default=None, max_length=16)
    callback_message: str | None = Field(default=None, sa_type=Text)
    external_url: str | None = Field(default=None, max_length=1024)  # e.g. the pipeline
    scan_requested_at: datetime | None = None
    deadline_at: datetime | None = None
    verified_scan_id: int | None = None
    finished_at: datetime | None = None
    error: str | None = Field(default=None, sa_type=Text)


class RemediationItem(SQLModel, table=True):
    """A finding (CVE in a package) a run is meant to fix."""

    __tablename__ = "remediation_item"
    __table_args__ = table_args(UniqueConstraint("remediation_id", "cve_id", "package", name="uq_remediation_item"))

    id: int | None = Field(default=None, primary_key=True)
    remediation_id: int = Field(foreign_key="remediation.id", ondelete="CASCADE", index=True)
    cve_id: str = Field(max_length=32)
    package: str = Field(max_length=255)
    manager: str = Field(max_length=16)
    installed_version: str = Field(max_length=255)
    fixed_version: str = Field(max_length=255)
    severity: str = Field(default="unknown", max_length=16)
    kev: bool = False
    state: str = Field(default=ItemState.OPEN, max_length=16)
    result_version: str | None = Field(default=None, max_length=255)  # installed after the run
    notified_at: datetime | None = None  # "update planned" mail sent


class RemediationEvent(SQLModel, table=True):
    """Log of a run (planned, approved, HTTP 201, callback, verified …)."""

    __tablename__ = "remediation_event"
    __table_args__ = table_args()

    id: int | None = Field(default=None, primary_key=True)
    remediation_id: int = Field(foreign_key="remediation.id", ondelete="CASCADE", index=True)
    at: datetime = Field(default_factory=utcnow)
    kind: str = Field(max_length=32)
    message: str = Field(sa_type=Text)
    user: str | None = Field(default=None, max_length=255)


class AppSetting(SQLModel, table=True):
    """Settings made in the web interface (notifications …), JSON values."""

    __tablename__ = "app_setting"
    __table_args__ = table_args()

    key: str = Field(primary_key=True, max_length=64)
    value: str = Field(default="null", sa_type=Text)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=255)

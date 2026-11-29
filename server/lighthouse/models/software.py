from datetime import datetime

from sqlalchemy import Text, UniqueConstraint
from sqlmodel import Field

from .base import HostChild, table_args


class Package(HostChild, table=True):
    # version is part of the key: several versions can be installed at once (kernels, installonly pkgs)
    __table_args__ = table_args(UniqueConstraint("host_id", "manager", "name", "arch", "version", name="uq_package"))

    manager: str = Field(max_length=16)  # dpkg | rpm | pacman | apk
    name: str = Field(max_length=255, index=True)
    arch: str = Field(default="", max_length=32)
    # Full version incl. epoch and release, e.g. "1:3.0.13-1~deb12u1"
    version: str = Field(max_length=255)
    # Source package (dpkg source, rpm sourcerpm, apk origin) - used for CVE matching
    source_name: str | None = Field(default=None, max_length=255, index=True)
    source_version: str | None = Field(default=None, max_length=255)
    origin: str | None = Field(default=None, max_length=255)  # repo / vendor
    installed_at: datetime | None = None


class Service(HostChild, table=True):
    """systemd units (services, timers, sockets)."""

    __table_args__ = table_args(UniqueConstraint("host_id", "name", name="uq_service"))

    name: str = Field(max_length=255, index=True)
    unit_type: str = Field(max_length=16)  # service | timer | socket
    description: str | None = Field(default=None, max_length=512)
    load_state: str | None = Field(default=None, max_length=32)
    active_state: str | None = Field(default=None, max_length=32)
    sub_state: str | None = Field(default=None, max_length=32)
    unit_file_state: str | None = Field(default=None, max_length=32)  # enabled | disabled | static | masked
    exec_path: str | None = Field(default=None, sa_type=Text)
    package_name: str | None = Field(default=None, max_length=255)


class CronJob(HostChild, table=True):
    __tablename__ = "cron_job"

    __table_args__ = table_args(UniqueConstraint("host_id", "source", "entry_hash", name="uq_cronjob"))

    # e.g. /etc/crontab, /etc/cron.d/certbot, crontab:root, /etc/cron.daily/logrotate
    source: str = Field(max_length=255)
    user: str | None = Field(default=None, max_length=64)
    schedule: str | None = Field(default=None, max_length=128)  # "*/5 * * * *", "@daily", "daily"
    command: str = Field(sa_type=Text)
    entry_hash: str = Field(max_length=64)  # sha256(source|user|schedule|command)


class HostSetting(HostChild, table=True):
    """Free key/value settings, e.g. updates.auto_enabled=true, ssh.permit_root_login=no."""

    __tablename__ = "host_setting"

    __table_args__ = table_args(UniqueConstraint("host_id", "key", name="uq_host_setting"))

    category: str = Field(max_length=64, index=True)
    key: str = Field(max_length=128, index=True)
    value: str | None = Field(default=None, sa_type=Text)

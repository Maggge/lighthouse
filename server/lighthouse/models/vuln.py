from datetime import datetime

from sqlalchemy import Index, Text, UniqueConstraint
from sqlmodel import Field, SQLModel

from .base import HostChild, table_args, utcnow


class Severity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NEGLIGIBLE = "negligible"  # e.g. Debian "unimportant"
    UNKNOWN = "unknown"

    ORDER = (CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN)
    RANK = {s: i for i, s in enumerate(ORDER)}  # lower = worse


class VulnRecord(SQLModel, table=True):
    """One OSV record (DEBIAN-CVE-…, UBUNTU-CVE-…, ALPINE-CVE-…, ALSA-…, RLSA-…)."""

    __tablename__ = "vuln_record"
    __table_args__ = table_args()

    id: str = Field(primary_key=True, max_length=128)
    ecosystem_base: str = Field(max_length=64, index=True)  # OSV directory, e.g. "Debian"
    modified: datetime | None = None
    published: datetime | None = None
    summary: str | None = Field(default=None, max_length=512)
    # the description text is stored once per CVE (cve.details), not per record
    severity: str = Field(default="unknown", max_length=16)
    cvss_score: float | None = None
    cvss_vector: str | None = Field(default=None, max_length=255)
    url: str | None = Field(default=None, max_length=512)  # advisory page


class VulnRecordCve(SQLModel, table=True):
    """CVE ids of a record (advisories like ALSA-2024:9333 cover several CVEs)."""

    __tablename__ = "vuln_record_cve"
    __table_args__ = table_args()

    record_id: str = Field(foreign_key="vuln_record.id", ondelete="CASCADE", max_length=128, primary_key=True)
    cve_id: str = Field(max_length=32, primary_key=True, index=True)


class VulnAffected(SQLModel, table=True):
    """A package of a record in one ecosystem (release) with its affected version ranges."""

    __tablename__ = "vuln_affected"
    __table_args__ = table_args(Index("ix_vuln_affected_lookup", "ecosystem", "package"))

    id: int | None = Field(default=None, primary_key=True)
    record_id: str = Field(foreign_key="vuln_record.id", ondelete="CASCADE", max_length=128, index=True)
    ecosystem: str = Field(max_length=128)  # e.g. "Debian:12", "Alpine:v3.20", "AlmaLinux:9"
    package: str = Field(max_length=255)
    # JSON: {"ranges": [[{"introduced": "0"}, {"fixed": "1.2-3"}], ...], "versions": [...]}
    ranges: str = Field(sa_type=Text)
    fixed_version: str | None = Field(default=None, max_length=255)  # highest fix, for display
    distro_severity: str | None = Field(default=None, max_length=16)  # normalized distro rating


class Cve(SQLModel, table=True):
    """Aggregated per CVE id from all records plus the CISA KEV catalog."""

    __table_args__ = table_args()

    id: str = Field(primary_key=True, max_length=32)  # CVE-2024-6119
    summary: str | None = Field(default=None, max_length=512)
    details: str | None = Field(default=None, sa_type=Text)
    severity: str = Field(default="unknown", max_length=16)
    cvss_score: float | None = None
    cvss_vector: str | None = Field(default=None, max_length=255)
    published: datetime | None = None
    kev: bool = Field(default=False, index=True)  # known exploited (CISA)
    kev_added: datetime | None = None
    kev_due_date: datetime | None = None
    kev_ransomware: bool = False
    kev_name: str | None = Field(default=None, max_length=255)
    updated_at: datetime = Field(default_factory=utcnow)


class VulnFinding(HostChild, table=True):
    """Current state: package on a host affected by a CVE (history via change_event)."""

    __tablename__ = "vuln_finding"
    __table_args__ = table_args(
        UniqueConstraint("host_id", "cve_id", "package", name="uq_vuln_finding"),
        Index("ix_vuln_finding_cve", "cve_id"),
    )

    cve_id: str = Field(max_length=32)
    package: str = Field(max_length=255)  # name used for matching (source package for dpkg/apk)
    manager: str = Field(max_length=16)
    installed_version: str = Field(max_length=255)
    fixed_version: str | None = Field(default=None, max_length=255)  # None = no fix yet
    severity: str = Field(default="unknown", max_length=16, index=True)
    record_ids: str = Field(default="", max_length=512)  # comma separated OSV ids


class FeedState(SQLModel, table=True):
    """Sync state per source: "osv:Debian", "kev"."""

    __tablename__ = "feed_state"
    __table_args__ = table_args()

    name: str = Field(primary_key=True, max_length=64)
    last_modified: datetime | None = None  # newest record modification seen
    etag: str | None = Field(default=None, max_length=255)
    last_sync_at: datetime | None = None
    last_full_sync_at: datetime | None = None
    last_error: str | None = Field(default=None, sa_type=Text)
    record_count: int = 0
    # JSON list of the releases stored at the last full sync (only what the fleet runs),
    # e.g. ["Debian:12", "Debian:13"]; "Red Hat:enterprise_linux:9*" = prefix
    ecosystems: str = Field(default="[]", sa_type=Text)

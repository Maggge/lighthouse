"""All table models. Importing this module registers them in SQLModel.metadata."""

from .base import as_utc, utcnow
from .enrollment import EnrollmentHost, EnrollmentToken
from .history import ChangeAction, ChangeEvent, EntityType, Scan
from .host import Host, HostKind
from .jobs import Job, JobSchedule, JobStatus, Worker
from .netscan import DiscoveredDevice, NetworkScanConfig
from .network import IpAddress, NetworkInterface, Port, Subnet
from .remediation import (
    AppSetting, ItemState, MaintenanceWindow, PolicyMode, Remediation, RemediationEvent, RemediationItem,
    RemediationStatus, UpdatePolicy, UpdateWebhook,
)
from .software import CronJob, HostSetting, Package, Service
from .user import AuthSource, Role, User, UserSession
from .vuln import Cve, FeedState, Severity, VulnAffected, VulnFinding, VulnRecord, VulnRecordCve

__all__ = [
    "AppSetting",
    "ItemState",
    "MaintenanceWindow",
    "PolicyMode",
    "Remediation",
    "RemediationEvent",
    "RemediationItem",
    "RemediationStatus",
    "UpdatePolicy",
    "UpdateWebhook",
    "AuthSource",
    "ChangeAction",
    "ChangeEvent",
    "Cve",
    "DiscoveredDevice",
    "CronJob",
    "EnrollmentHost",
    "EnrollmentToken",
    "EntityType",
    "FeedState",
    "Host",
    "HostKind",
    "HostSetting",
    "IpAddress",
    "Job",
    "JobSchedule",
    "JobStatus",
    "NetworkInterface",
    "NetworkScanConfig",
    "Package",
    "Port",
    "Role",
    "Scan",
    "Service",
    "Severity",
    "Subnet",
    "User",
    "UserSession",
    "VulnAffected",
    "VulnFinding",
    "VulnRecord",
    "VulnRecordCve",
    "Worker",
    "as_utc",
    "utcnow",
]

"""Matches the installed packages of a host against the stored OSV data."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy import or_
from sqlmodel import Session, select

from ...config import get_settings
from ...models import EntityType, Host, HostKind, Package, Severity, VulnAffected, VulnFinding, VulnRecord, VulnRecordCve, utcnow
from ..ingest import EntitySpec, IngestContext, sync_collection
from ..versions import compare
from . import ranges as osv_ranges
from . import severity as sev
from .ecosystems import Target, package_key, target_for

CHUNK = 500
# Containers run the host's kernel: kernel headers inside an image (linux-libc-dev,
# kernel-headers, Alpine linux-headers) would add thousands of irrelevant kernel CVEs.
KERNEL_PACKAGE = re.compile(r"^(linux|linux-.+|kernel|kernel-.+)$")
MANAGER_OF_BASE = {"Debian": "dpkg", "Ubuntu": "dpkg", "Alpine": "apk"}  # rest: rpm

FINDING_SPEC = EntitySpec(
    VulnFinding,
    EntityType.VULNERABILITY,
    key_fields=("cve_id", "package"),
    fields=("cve_id", "package", "manager", "installed_version", "fixed_version", "severity", "record_ids"),
    tracked=("installed_version", "fixed_version", "severity"),
)


@dataclass
class MatchResult:
    host_id: int
    target: str | None
    findings: int
    changes: dict


def _ecosystem_filter(target: Target):
    if not target.prefix:
        return VulnAffected.ecosystem == target.ecosystem
    return or_(VulnAffected.ecosystem.like(target.ecosystem + "::%"),
               VulnAffected.ecosystem.like(target.ecosystem + ".%"))


def compute_findings(session: Session, host: Host, include_negligible: bool | None = None) -> list[dict]:
    """Findings for the host's current packages (not stored)."""
    target = target_for(host.os_id, host.os_version_id)
    if target is None:
        return []
    if include_negligible is None:
        include_negligible = get_settings().cve_include_negligible
    manager = MANAGER_OF_BASE.get(target.base, "rpm")

    installed: dict[str, set[str]] = defaultdict(set)  # matched package name -> versions
    for p in session.exec(select(Package).where(Package.host_id == host.id, Package.manager == manager)).all():
        name, version = package_key(p.manager, p.name, p.version, p.source_name, p.source_version)
        if host.kind == HostKind.CONTAINER and KERNEL_PACKAGE.match(name):
            continue
        if name and version:
            installed[name].add(version)
    if not installed:
        return []

    names = sorted(installed)
    affected_rows: list[VulnAffected] = []
    for i in range(0, len(names), CHUNK):
        affected_rows += session.exec(
            select(VulnAffected).where(_ecosystem_filter(target), VulnAffected.package.in_(names[i:i + CHUNK]))
        ).all()
    if not affected_rows:
        return []

    record_ids = sorted({a.record_id for a in affected_rows})
    records: dict[str, VulnRecord] = {}
    cves_of: dict[str, list[str]] = defaultdict(list)
    for i in range(0, len(record_ids), CHUNK):
        chunk = record_ids[i:i + CHUNK]
        records.update({r.id: r for r in session.exec(select(VulnRecord).where(VulnRecord.id.in_(chunk))).all()})
        for rid, cve in session.exec(select(VulnRecordCve.record_id, VulnRecordCve.cve_id)
                                     .where(VulnRecordCve.record_id.in_(chunk))).all():
            cves_of[rid].append(cve)

    # (cve, package) -> aggregated finding
    found: dict[tuple[str, str], dict] = {}
    for row in affected_rows:
        record = records.get(row.record_id)
        if record is None:
            continue
        severity = row.distro_severity or record.severity
        if severity == Severity.NEGLIGIBLE and not include_negligible:
            continue
        spec = json.loads(row.ranges)
        for version in installed[row.package]:
            hit, fix = osv_ranges.evaluate(spec, version, manager)
            if not hit:
                continue
            for cve in cves_of.get(row.record_id) or [row.record_id]:
                key = (cve, row.package)
                f = found.get(key)
                if f is None:
                    found[key] = {
                        "cve_id": cve[:32], "package": row.package, "manager": manager,
                        "installed_version": version, "fixed_version": fix, "severity": severity,
                        "_records": {row.record_id}, "_unfixed": fix is None,
                    }
                    continue
                # several rows/versions for the same CVE+package: oldest installed version,
                # highest required fix, "no fix" wins, worst severity
                if compare(manager, version, f["installed_version"]) < 0:
                    f["installed_version"] = version
                f["_unfixed"] = f["_unfixed"] or fix is None
                if fix and (f["fixed_version"] is None or compare(manager, fix, f["fixed_version"]) > 0):
                    f["fixed_version"] = fix
                f["severity"] = sev.worst(f["severity"], severity)
                f["_records"].add(row.record_id)
    findings = []
    for f in found.values():
        if f.pop("_unfixed"):
            f["fixed_version"] = None
        f["record_ids"] = ",".join(sorted(f.pop("_records")))[:512]
        findings.append(f)
    return findings


def match_host(session: Session, host: Host) -> MatchResult:
    """Update vuln_finding of one host (or container); history goes to change_event. No commit."""
    findings = compute_findings(session, host)
    ctx = IngestContext(session=session, scan=None, now=utcnow())
    sync_collection(ctx, host.id, FINDING_SPEC, findings)
    target = target_for(host.os_id, host.os_version_id)
    return MatchResult(host.id, target.ecosystem if target else None, len(findings), ctx.summary())

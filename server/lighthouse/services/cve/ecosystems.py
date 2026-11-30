"""Which OSV data applies to a host, and which package name/version is matched.

Verified against the OSV data (2026-11):
  Debian   "Debian:12"                       source package, Debian version      DEBIAN-CVE-*
  Ubuntu   "Ubuntu:24.04:LTS", "Ubuntu:24.10" source package                     UBUNTU-CVE-*
  Alpine   "Alpine:v3.20"                    origin package, apk version        ALPINE-CVE-*
  Alma     "AlmaLinux:9"                     binary rpm, epoch:version-release  ALSA-*
  Rocky    "Rocky Linux:9"                   binary rpm                         RLSA-*
  RHEL     "Red Hat:enterprise_linux:9::baseos" (one per repository)            RHSA-*
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    """One OSV ecosystem directory and which of its records/ecosystems we keep."""

    base: str  # OSV directory name
    record_prefixes: tuple[str, ...]
    keep_ecosystem: re.Pattern  # affected[].package.ecosystem values stored


SOURCES: dict[str, Source] = {
    "Debian": Source("Debian", ("DEBIAN-CVE-",), re.compile(r"^Debian:\d+$")),
    # Ubuntu Pro / FIPS streams need a subscription: not stored (the zip is huge anyway)
    "Ubuntu": Source("Ubuntu", ("UBUNTU-CVE-",), re.compile(r"^Ubuntu:\d+\.\d+(:LTS)?$")),
    "Alpine": Source("Alpine", ("ALPINE-CVE-",), re.compile(r"^Alpine:v\d+\.\d+$")),
    "AlmaLinux": Source("AlmaLinux", ("ALSA-",), re.compile(r"^AlmaLinux:\d+$")),
    "Rocky Linux": Source("Rocky Linux", ("RLSA-",), re.compile(r"^Rocky Linux:\d+$")),
    # only the main RHEL streams, not EUS/AUS/E4S/TUS or other products
    "Red Hat": Source("Red Hat", ("RHSA-",), re.compile(r"^Red Hat:enterprise_linux:\d+(::[a-z_]+|\.\d+)$")),
}


@dataclass(frozen=True)
class Target:
    """What a host is matched against."""

    base: str  # key of SOURCES
    ecosystem: str  # exact ecosystem, or a prefix if prefix=True
    prefix: bool = False
    label: str = ""


def _major_minor(version: str | None) -> tuple[str, str] | None:
    m = re.match(r"^(\d+)(?:\.(\d+))?", version or "")
    return (m.group(1), m.group(2) or "") if m else None


def target_for(os_id: str | None, os_version_id: str | None) -> Target | None:
    """OSV ecosystem for /etc/os-release ID and VERSION_ID, None if not covered."""
    os_id = (os_id or "").lower()
    mm = _major_minor(os_version_id)
    if mm is None:
        return None  # e.g. Debian testing/sid, Alpine edge: no stable release data
    major, minor = mm
    if os_id == "debian":
        return Target("Debian", f"Debian:{major}", label=f"Debian {major}")
    if os_id == "ubuntu" and minor:
        lts = minor == "04" and int(major) % 2 == 0
        eco = f"Ubuntu:{major}.{minor}" + (":LTS" if lts else "")
        return Target("Ubuntu", eco, label=f"Ubuntu {major}.{minor}")
    if os_id == "alpine" and minor:
        return Target("Alpine", f"Alpine:v{major}.{minor}", label=f"Alpine {major}.{minor}")
    if os_id == "almalinux":
        return Target("AlmaLinux", f"AlmaLinux:{major}", label=f"AlmaLinux {major}")
    if os_id == "rocky":
        return Target("Rocky Linux", f"Rocky Linux:{major}", label=f"Rocky Linux {major}")
    if os_id == "rhel":
        # RHEL <= 9: one ecosystem per repository (::baseos, ::appstream …); RHEL 10: "…:10.2"
        return Target("Red Hat", f"Red Hat:enterprise_linux:{major}", prefix=True, label=f"RHEL {major}")
    return None


def matches_target(ecosystem: str, target: Target) -> bool:
    if not target.prefix:
        return ecosystem == target.ecosystem
    return ecosystem.startswith(target.ecosystem + "::") or ecosystem.startswith(target.ecosystem + ".")


def package_key(manager: str, name: str, version: str, source_name: str | None,
                source_version: str | None) -> tuple[str, str]:
    """(package name, version) as used in the OSV data of the host's distribution."""
    if manager == "dpkg":  # Debian/Ubuntu track source packages
        return source_name or name, source_version or version
    if manager == "apk":  # Alpine: origin package, binary version (same as origin's)
        return source_name or name, version
    return name, version  # rpm: binary package with epoch:version-release


def target_key(target: Target) -> str:
    return target.ecosystem + ("*" if target.prefix else "")


def target_from_key(base: str, key: str) -> Target:
    return Target(base, key.rstrip("*"), prefix=key.endswith("*"))

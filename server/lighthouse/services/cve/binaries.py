"""Installed binary packages behind a finding (findings are per source package)."""

from __future__ import annotations

from pydantic import BaseModel
from sqlalchemy import or_
from sqlmodel import Session, select

from ...models import Package
from .ecosystems import package_key


class BinaryPackage(BaseModel):
    """Installed package as the package manager shows it (apt list, rpm -q, apk info)."""

    name: str
    version: str


def binaries_for(session: Session, findings: list[tuple[int, str, str]]) -> dict[tuple[int, str], list[BinaryPackage]]:
    """(host_id, matched package, manager) -> installed binary packages behind it.

    Debian/Ubuntu/Alpine data is per source package (e.g. "brotli"); installed are binary
    packages built from it ("libbrotli1"). For RPM the matched package is the binary itself."""
    wanted = {(h, p) for h, p, _m in findings}
    if not wanted:
        return {}
    host_ids = sorted({h for h, _p in wanted})
    names = sorted({p for _h, p in wanted})
    result: dict[tuple[int, str], list[BinaryPackage]] = {}
    for i in range(0, len(names), 500):
        chunk = names[i:i + 500]
        rows = session.exec(
            select(Package.host_id, Package.manager, Package.name, Package.version, Package.source_name,
                   Package.source_version)
            .where(Package.host_id.in_(host_ids), or_(Package.source_name.in_(chunk), Package.name.in_(chunk)))
            .order_by(Package.name)
        ).all()
        for host_id, manager, name, version, source_name, source_version in rows:
            key = (host_id, package_key(manager, name, version, source_name, source_version)[0])
            if key in wanted:
                lst = result.setdefault(key, [])
                if not any(b.name == name and b.version == version for b in lst):
                    lst.append(BinaryPackage(name=name, version=version))
    return result

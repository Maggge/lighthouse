"""Loads OSV data and the CISA KEV catalog into the database.

First run per ecosystem: <base>/all.zip (streamed to a temp file, parsed record by record).
Afterwards: <base>/modified_id.csv (newest first) up to the last seen timestamp, and only
the changed <id>.json files.
"""

from __future__ import annotations

import json
import logging
import random
import re
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO
from urllib.parse import quote

import httpx
from sqlalchemy import delete, func, insert
from sqlalchemy.exc import OperationalError
from sqlmodel import Session, select

from ...config import get_settings
from ...models import Cve, FeedState, Severity, VulnAffected, VulnRecord, VulnRecordCve, as_utc, utcnow
from . import ranges as osv_ranges
from . import severity as sev
from .ecosystems import SOURCES, Source, Target, matches_target, target_from_key, target_key

log = logging.getLogger(__name__)

# Tests replace this with an httpx.MockTransport.
transport: httpx.BaseTransport | None = None

CHUNK = 500
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MANAGER_OF_BASE = {"Debian": "dpkg", "Ubuntu": "dpkg", "Alpine": "apk"}  # rest: rpm
# More changes than this -> download all.zip instead of single records (Ubuntu's zip is ~850 MB)
FULL_SYNC_THRESHOLD = {"Ubuntu": 100_000}
DEFAULT_FULL_SYNC_THRESHOLD = 5_000
Progress = Callable[[str], None]


def _http() -> httpx.Client:
    return httpx.Client(transport=transport, timeout=httpx.Timeout(60, read=300), follow_redirects=True,
                        headers={"User-Agent": "lighthouse-cve-sync"})


def _url(base: str, path: str) -> str:
    return f"{get_settings().osv_url.rstrip('/')}/{quote(base)}/{path}"


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


# --------------------------------------------------------------------------- parsing


@dataclass
class Parsed:
    record: dict
    affected: list[dict]
    cves: list[str]
    details: str | None = None  # CVE description, stored in cve.details


@dataclass
class Description:
    rank: int  # per-CVE record (DEBIAN-CVE-…) beats advisory text (ALSA-…)
    summary: str | None
    details: str | None


def cve_ids_of(data: dict) -> list[str]:
    ids = [data.get("id", "")] + list(data.get("aliases") or []) + list(data.get("upstream") or []) \
        + list(data.get("related") or [])
    # DEBIAN-CVE-2024-6119 -> CVE-2024-6119
    ids += [i.split("-", 1)[1] for i in ids if re.match(r"^[A-Z]+-CVE-\d{4}-\d+$", i)]
    return sorted({i for i in ids if CVE_RE.match(i)})


def _advisory_url(data: dict) -> str | None:
    refs = data.get("references") or []
    for kind in ("ADVISORY", "WEB"):
        for ref in refs:
            if ref.get("type") == kind and ref.get("url"):
                return ref["url"][:512]
    return None


def parse_record(data: dict, source: Source, targets: list[Target] | None = None) -> Parsed | None:
    """Relevant part of an OSV record, None if it is not used (other prefix, no matching package).

    ``targets``: only keep releases the fleet runs (all supported releases if None)."""
    rid = data.get("id", "")
    if not rid.startswith(source.record_prefixes) or data.get("withdrawn"):
        return None
    manager = MANAGER_OF_BASE.get(source.base, "rpm")
    cvss_score, cvss_vector = sev.best_cvss(data.get("severity"))
    affected = []
    for a in data.get("affected") or []:
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem", ""), pkg.get("name")
        if not name or not source.keep_ecosystem.match(eco):
            continue
        if targets is not None and not any(matches_target(eco, t) for t in targets):
            continue
        spec = {"ranges": [r["events"] for r in a.get("ranges") or [] if r.get("type") == "ECOSYSTEM"]}
        if not spec["ranges"] and a.get("versions"):
            spec["versions"] = a["versions"]  # only explicit versions, no ranges
        if not spec["ranges"] and not spec.get("versions"):
            continue
        affected.append({
            "record_id": rid, "ecosystem": eco[:128], "package": name[:255],
            "ranges": json.dumps(spec, separators=(",", ":")),
            "fixed_version": (osv_ranges.highest_fix(spec, manager) or "")[:255] or None,
            "distro_severity": sev.distro_rating(data, a),
        })
    if not affected:
        return None
    # Record level: only ratings that apply to the whole record (Ubuntu priority, RHEL impact).
    # Per-release ratings (Debian urgency) stay on the affected rows: "unimportant" for Debian 13
    # must not hide the same CVE on Debian 12, where it is not rated.
    rating = sev.distro_rating(data, {})
    record = {
        "id": rid, "ecosystem_base": source.base, "modified": _dt(data.get("modified")),
        "published": _dt(data.get("published")), "summary": (data.get("summary") or "")[:512] or None,
        "severity": rating or sev.from_score(cvss_score),
        "cvss_score": cvss_score, "cvss_vector": (cvss_vector or "")[:255] or None, "url": _advisory_url(data),
    }
    return Parsed(record=record, affected=affected, cves=cve_ids_of(data), details=data.get("details"))


def collect_descriptions(items: list[Parsed], into: dict[str, Description]) -> None:
    for p in items:
        if not p.details:
            continue
        rank = 2 if "-CVE-" in p.record["id"] else 1
        first_line = p.details.strip().split("\n")[0]
        for cve in p.cves:
            cur = into.get(cve)
            if cur is None or (rank, len(p.details)) > (cur.rank, len(cur.details or "")):
                into[cve] = Description(rank, (p.record["summary"] or first_line)[:512] or None, p.details)


# --------------------------------------------------------------------------- storing

# MariaDB/MySQL errors that only mean "try again": snapshot conflict (two ecosystems update
# the same CVE rows in parallel), deadlock, lock wait timeout.
TRANSIENT_DB_ERRORS = {1020, 1213, 1205}


def commit_retrying(session: Session, work: Callable[[], object], attempts: int = 6):
    """Run ``work`` and commit; on a transient conflict roll back and run it again."""
    for attempt in range(attempts):
        try:
            result = work()
            session.commit()
            return result
        except OperationalError as exc:
            code = exc.orig.args[0] if exc.orig is not None and exc.orig.args else None
            session.rollback()
            if code not in TRANSIENT_DB_ERRORS or attempt == attempts - 1:
                raise
            log.info("transient DB conflict (%s), retrying chunk", code)
            time.sleep(0.2 * 2 ** attempt + random.random() * 0.3)
    return None


def store(session: Session, items: list[Parsed], removed_ids: Iterable[str] = ()) -> set[str]:
    """Replace the given records (and delete removed/withdrawn ones). Returns touched CVE ids."""
    ids = [p.record["id"] for p in items] + list(removed_ids)
    touched: set[str] = set()
    for i in range(0, len(ids), CHUNK):
        chunk = ids[i:i + CHUNK]
        touched.update(session.exec(select(VulnRecordCve.cve_id).where(VulnRecordCve.record_id.in_(chunk))).all())
        # explicit child deletes: don't rely on ON DELETE CASCADE being active
        session.exec(delete(VulnAffected).where(VulnAffected.record_id.in_(chunk)))
        session.exec(delete(VulnRecordCve).where(VulnRecordCve.record_id.in_(chunk)))
        session.exec(delete(VulnRecord).where(VulnRecord.id.in_(chunk)))
    if items:
        session.execute(insert(VulnRecord), [p.record for p in items])
        session.execute(insert(VulnRecordCve), [{"record_id": p.record["id"], "cve_id": c} for p in items for c in p.cves])
        rows = [a for p in items for a in p.affected]
        for i in range(0, len(rows), CHUNK * 4):
            session.execute(insert(VulnAffected), rows[i:i + CHUNK * 4])
    touched.update(c for p in items for c in p.cves)
    return touched


def refresh_cves(session: Session, cve_ids: Iterable[str], descriptions: dict[str, Description] | None = None) -> None:
    """Recompute the aggregated cve rows (CVSS, severity, published) from their records and set
    descriptions from this sync (an existing per-CVE description is not replaced by advisory text)."""
    descriptions = descriptions or {}
    cve_ids = sorted(set(cve_ids))
    for i in range(0, len(cve_ids), CHUNK):
        commit_retrying(session, lambda chunk=cve_ids[i:i + CHUNK]: _refresh_chunk(session, chunk, descriptions))


def _refresh_chunk(session: Session, chunk: list[str], descriptions: dict[str, Description]) -> None:
    rows = session.exec(
        select(VulnRecordCve.cve_id, VulnRecord).join(VulnRecord, VulnRecord.id == VulnRecordCve.record_id)
        .where(VulnRecordCve.cve_id.in_(chunk))
    ).all()
    by_cve: dict[str, list[VulnRecord]] = {}
    for cve_id, rec in rows:
        by_cve.setdefault(cve_id, []).append(rec)
    existing = {c.id: c for c in session.exec(select(Cve).where(Cve.id.in_(chunk))).all()}
    now = utcnow()
    for cve_id in chunk:
        recs = by_cve.get(cve_id)
        cve = existing.get(cve_id)
        if not recs:
            if cve is not None and not cve.kev:
                session.delete(cve)
            continue
        if cve is None:
            cve = Cve(id=cve_id)
        desc = descriptions.get(cve_id)
        # per-CVE records (DEBIAN-CVE-…) describe the CVE, advisories (ALSA-…) only the update
        if desc is not None and (not cve.details or desc.rank == 2):
            cve.details, cve.summary = desc.details, desc.summary
        scored = [r for r in recs if r.cvss_score is not None]
        if scored:
            top = max(scored, key=lambda r: r.cvss_score)
            cve.cvss_score, cve.cvss_vector = top.cvss_score, top.cvss_vector
            cve.severity = sev.from_score(top.cvss_score)
        else:
            cve.cvss_score = cve.cvss_vector = None
            cve.severity = sev.worst(*(r.severity for r in recs if r.severity != Severity.UNKNOWN))
        published = [as_utc(r.published) for r in recs if r.published]
        cve.published = min(published) if published else None
        cve.updated_at = now
        session.add(cve)
    session.flush()


# --------------------------------------------------------------------------- downloading


@dataclass
class SyncResult:
    base: str
    mode: str  # full | incremental | unchanged
    records: int = 0
    removed: int = 0
    touched_cves: set[str] = field(default_factory=set)
    descriptions: dict[str, Description] = field(default_factory=dict)


def _feed(session: Session, name: str) -> FeedState:
    return session.get(FeedState, name) or FeedState(name=name)


def _modified_since(http: httpx.Client, base: str, since: datetime | None,
                    limit: int) -> tuple[datetime | None, list[str] | None]:
    """(newest timestamp, ids modified after ``since``) — ids None if more than ``limit``."""
    newest = None
    ids: list[str] = []
    with http.stream("GET", _url(base, "modified_id.csv")) as r:
        r.raise_for_status()
        for line in r.iter_lines():
            ts_text, _, rid = line.partition(",")
            ts = _dt(ts_text.strip())
            if ts is None:
                continue
            newest = newest or ts
            if since is not None and ts <= since:
                break  # sorted newest first
            if since is None:
                return newest, None  # only the newest timestamp was needed
            ids.append(rid.strip().split("/")[-1])
            if len(ids) > limit:
                return newest, None
    if since is None:
        return newest, None  # first sync (also with an empty list): always full
    return newest, ids


def _zip_records(file: BinaryIO, source: Source) -> Iterator[tuple[str, dict]]:
    # takes the open file rather than its path: Windows won't reopen a NamedTemporaryFile
    with zipfile.ZipFile(file) as zf:
        for info in zf.infolist():
            name = info.filename.rsplit("/", 1)[-1]
            if not name.endswith(".json") or not name.startswith(source.record_prefixes):
                continue
            try:
                yield name[:-5], json.loads(zf.read(info))
            except ValueError:
                log.warning("%s: unreadable record %s", source.base, name)


def stored_targets(session: Session, base: str) -> set[str]:
    feed = session.get(FeedState, f"osv:{base}")
    return set(json.loads(feed.ecosystems or "[]")) if feed and feed.last_full_sync_at else set()


def sync_ecosystem(session: Session, base: str, targets: list[Target], full: bool = False,
                   progress: Progress | None = None) -> SyncResult:
    """Bring one OSV ecosystem up to date for the given releases. Commits in chunks.

    A release that was not stored at the last full sync (new host OS) forces a full sync."""
    source = SOURCES[base]
    progress = progress or (lambda _t: None)
    feed = _feed(session, f"osv:{base}")
    wanted = {target_key(t) for t in targets}
    stored = stored_targets(session, base)
    if not wanted <= stored:
        # new release in the fleet: reload; releases nobody runs any more are dropped
        full = True
        targets = list({target_key(t): t for t in targets}.values())
    else:
        # keep everything stored up to date, not only what is needed right now
        targets = [target_from_key(base, k) for k in sorted(stored)]
    limit = FULL_SYNC_THRESHOLD.get(base, DEFAULT_FULL_SYNC_THRESHOLD)
    with _http() as http:
        # first sync (or forced): full. Afterwards changes since the newest seen record
        # (an empty ecosystem has none: then since the last full sync)
        since = None
        if not full and feed.last_full_sync_at is not None:
            since = as_utc(feed.last_modified or feed.last_full_sync_at)
        newest, changed = _modified_since(http, base, since, limit)
        if changed is not None:
            result = _sync_incremental(session, http, source, targets, changed, progress)
        else:
            result = _sync_full(session, http, source, targets, progress)
    progress(f"{base}: CVE-Übersicht aktualisieren …")
    refresh_cves(session, result.touched_cves, result.descriptions)

    def update_feed() -> None:
        feed = _feed(session, f"osv:{base}")
        feed.last_modified = newest or feed.last_modified
        feed.last_sync_at = utcnow()
        if result.mode == "full":
            feed.last_full_sync_at = feed.last_sync_at
            feed.ecosystems = json.dumps(sorted(target_key(t) for t in targets))
        feed.last_error = None
        feed.record_count = session.exec(
            select(func.count()).select_from(VulnRecord).where(VulnRecord.ecosystem_base == base)
        ).one()
        session.add(feed)

    commit_retrying(session, update_feed)
    return result


def _sync_full(session: Session, http: httpx.Client, source: Source, targets: list[Target],
               progress: Progress) -> SyncResult:
    result = SyncResult(source.base, "full")
    tmp_dir = get_settings().cve_tmp_dir
    with tempfile.NamedTemporaryFile(suffix=".zip", dir=tmp_dir) as tmp:
        with http.stream("GET", _url(source.base, "all.zip")) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length") or 0)
            done = 0
            for chunk in r.iter_bytes(1 << 20):
                tmp.write(chunk)
                done += len(chunk)
                if total and done % (32 << 20) < (1 << 20):
                    progress(f"{source.base}: Download {done * 100 // total} %")
        tmp.flush()
        seen: set[str] = set()
        batch: list[Parsed] = []
        for n, (rid, data) in enumerate(_zip_records(tmp, source), 1):
            parsed = parse_record(data, source, targets)
            if parsed is not None:
                batch.append(parsed)
                seen.add(rid)
            if len(batch) >= CHUNK:
                collect_descriptions(batch, result.descriptions)
                result.touched_cves |= commit_retrying(session, lambda b=batch: store(session, b))
                result.records += len(batch)
                batch = []
                progress(f"{source.base}: {n} Datensätze verarbeitet")
        collect_descriptions(batch, result.descriptions)
        result.touched_cves |= commit_retrying(session, lambda: store(session, batch))
        result.records += len(batch)
        # records that disappeared (withdrawn, out of scope)
        stale = [i for i in session.exec(select(VulnRecord.id).where(VulnRecord.ecosystem_base == source.base)).all()
                 if i not in seen]
        result.touched_cves |= commit_retrying(session, lambda: store(session, [], stale))
        result.removed = len(stale)
    return result


def _sync_incremental(session: Session, http: httpx.Client, source: Source, targets: list[Target],
                      ids: list[str], progress: Progress) -> SyncResult:
    result = SyncResult(source.base, "incremental" if ids else "unchanged")
    ids = [i for i in dict.fromkeys(ids) if i.startswith(source.record_prefixes)]

    def fetch(rid: str) -> tuple[str, dict | None]:
        r = http.get(_url(source.base, f"{quote(rid)}.json"))
        if r.status_code == 404:
            return rid, None
        r.raise_for_status()
        return rid, r.json()

    with ThreadPoolExecutor(max_workers=8) as pool:
        for i in range(0, len(ids), CHUNK):
            chunk = ids[i:i + CHUNK]
            parsed, removed = [], []
            for rid, data in pool.map(fetch, chunk):
                p = parse_record(data, source, targets) if data else None
                (parsed.append(p) if p else removed.append(rid))
            collect_descriptions(parsed, result.descriptions)
            result.touched_cves |= commit_retrying(session, lambda p=parsed, r=removed: store(session, p, r))
            result.records += len(parsed)
            result.removed += len(removed)
            progress(f"{source.base}: {min(i + CHUNK, len(ids))}/{len(ids)} geänderte Datensätze")
    return result


def sync_kev(session: Session) -> int:
    """CISA Known Exploited Vulnerabilities: flag CVEs that are exploited in the wild."""
    settings = get_settings()
    feed = _feed(session, "kev")
    headers = {"If-None-Match": feed.etag} if feed.etag else {}
    with _http() as http:
        r = http.get(settings.kev_url, headers=headers)
    feed.last_sync_at = utcnow()
    if r.status_code == 304:
        session.add(feed)
        session.commit()
        return feed.record_count
    r.raise_for_status()
    entries = {v["cveID"]: v for v in r.json().get("vulnerabilities", []) if CVE_RE.match(v.get("cveID", ""))}
    existing = {c.id: c for c in session.exec(select(Cve).where(Cve.kev)).all()}
    for cve_id, cve in existing.items():
        if cve_id not in entries:
            cve.kev, cve.kev_added, cve.kev_due_date, cve.kev_ransomware, cve.kev_name = False, None, None, False, None
            session.add(cve)
    ids = list(entries)
    for i in range(0, len(ids), CHUNK):
        chunk = ids[i:i + CHUNK]
        rows = {c.id: c for c in session.exec(select(Cve).where(Cve.id.in_(chunk))).all()}
        for cve_id in chunk:
            v = entries[cve_id]
            cve = rows.get(cve_id) or Cve(id=cve_id, summary=(v.get("shortDescription") or "")[:512] or None)
            cve.kev = True
            cve.kev_added = _dt(v.get("dateAdded"))
            cve.kev_due_date = _dt(v.get("dueDate"))
            cve.kev_ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            cve.kev_name = (v.get("vulnerabilityName") or "")[:255] or None
            session.add(cve)
    feed.etag = (r.headers.get("etag") or "")[:255] or None
    feed.record_count = len(entries)
    feed.last_error = None
    session.add(feed)
    session.commit()
    return len(entries)

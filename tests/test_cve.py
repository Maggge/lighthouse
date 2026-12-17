import io
import json
import zipfile

import httpx
import pytest
from sqlmodel import Session, select

from conftest import ENROLL
from lighthouse.config import get_settings
from lighthouse.models import ChangeEvent, Cve, FeedState, Host, HostKind, Job, Package, VulnAffected, VulnFinding
from lighthouse.services.cve import ranges, severity, sync
from lighthouse.services.cve.ecosystems import SOURCES, package_key, target_for
from lighthouse.services.cve.matcher import compute_findings
from lighthouse.worker import queue
from lighthouse.worker.main import WorkerProcess

# --------------------------------------------------------------------------- pure functions


@pytest.mark.parametrize("manager,events,version,affected,fix", [
    # Debian backport: the ~deb12uN suffix sorts below the plain version
    ("dpkg", [{"introduced": "0"}, {"fixed": "3.0.14-1~deb12u2"}], "3.0.14-1~deb12u1", True, "3.0.14-1~deb12u2"),
    ("dpkg", [{"introduced": "0"}, {"fixed": "3.0.14-1~deb12u2"}], "3.0.14-1~deb12u2", False, None),
    ("dpkg", [{"introduced": "0"}, {"fixed": "3.0.14-1~deb12u2"}], "3.0.15-1", False, None),
    ("dpkg", [{"introduced": "0"}], "99:1.0", True, None),  # no fix yet
    # RPM with epoch: missing epoch counts as 0
    ("rpm", [{"introduced": "0"}, {"fixed": "1:3.2.2-6.el9_5"}], "1:3.2.2-5.el9", True, "1:3.2.2-6.el9_5"),
    ("rpm", [{"introduced": "0"}, {"fixed": "1:3.2.2-6.el9_5"}], "3.9.0-1.el9", True, "1:3.2.2-6.el9_5"),
    ("rpm", [{"introduced": "0"}, {"fixed": "1:3.2.2-6.el9_5"}], "1:3.2.2-6.el9_5", False, None),
    # Alpine: introduced in a later branch
    ("apk", [{"introduced": "3.3.0"}, {"fixed": "3.3.2-r0"}], "3.3.1-r0", True, "3.3.2-r0"),
    ("apk", [{"introduced": "3.3.0"}, {"fixed": "3.3.2-r0"}], "3.2.9-r0", False, None),
    ("apk", [{"introduced": "3.3.0"}, {"fixed": "3.3.2-r0"}], "3.3.2-r1", False, None),
    # last_affected and several intervals
    ("dpkg", [{"introduced": "1.0"}, {"last_affected": "1.5"}], "1.5", True, None),
    ("dpkg", [{"introduced": "1.0"}, {"last_affected": "1.5"}], "1.6", False, None),
    ("dpkg", [{"introduced": "1.0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.3"}], "1.5", False, None),
    ("dpkg", [{"fixed": "2.3"}, {"introduced": "2.0"}, {"introduced": "1.0"}, {"fixed": "1.2"}], "2.1", True, "2.3"),
])
def test_range_evaluation(manager, events, version, affected, fix):
    assert ranges.evaluate({"ranges": [events]}, version, manager) == (affected, fix)


def test_explicit_versions_and_highest_fix():
    spec = {"ranges": [], "versions": ["1.0-1", "1.0-2"]}
    assert ranges.evaluate(spec, "1.0-2", "dpkg") == (True, None)
    assert ranges.evaluate(spec, "1.0-3", "dpkg") == (False, None)
    spec = {"ranges": [[{"introduced": "0"}, {"fixed": "1.10"}], [{"introduced": "2"}, {"fixed": "1.9"}]]}
    assert ranges.highest_fix(spec, "dpkg") == "1.10"


@pytest.mark.parametrize("os_id,version,expected", [
    ("debian", "12", "Debian:12"),
    ("debian", None, None),  # testing/sid
    ("ubuntu", "24.04", "Ubuntu:24.04:LTS"),
    ("ubuntu", "24.10", "Ubuntu:24.10"),
    ("ubuntu", "23.04", "Ubuntu:23.04"),  # odd year: no LTS
    ("alpine", "3.20.3", "Alpine:v3.20"),
    ("alpine", "edge", None),
    ("almalinux", "9.4", "AlmaLinux:9"),
    ("rocky", "8.10", "Rocky Linux:8"),
    ("rhel", "9.4", "Red Hat:enterprise_linux:9"),
    ("fedora", "45", None),
    ("arch", None, None),
])
def test_target_for(os_id, version, expected):
    t = target_for(os_id, version)
    assert (t.ecosystem if t else None) == expected
    if os_id == "rhel":
        assert t.prefix


def test_package_key():
    assert package_key("dpkg", "libssl3", "3.0.13-1~deb12u1", "openssl", "3.0.13-1~deb12u1") == \
        ("openssl", "3.0.13-1~deb12u1")
    assert package_key("dpkg", "bash", "5.2-1+b1", "bash", "5.2-1") == ("bash", "5.2-1")  # binNMU
    assert package_key("apk", "libcrypto3", "3.3.2-r0", "openssl", "3.3.2-r0") == ("openssl", "3.3.2-r0")
    assert package_key("rpm", "openssl-libs", "1:3.2.2-6.el9", "openssl", "3.2.2-6.el9") == \
        ("openssl-libs", "1:3.2.2-6.el9")


def test_severity_mapping():
    assert severity.best_cvss([{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]) == \
        (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    assert severity.from_score(9.8) == "critical" and severity.from_score(5) == "medium"
    assert severity.distro_rating({}, {"ecosystem_specific": {"urgency": "unimportant"}}) == "negligible"
    assert severity.distro_rating({}, {"ecosystem_specific": {"urgency": "not yet assigned"}}) is None
    assert severity.distro_rating({"severity": [{"type": "Ubuntu", "score": "high"}]}, {}) == "high"
    assert severity.distro_rating({"summary": "Important: openssl security update"}, {}) == "high"
    assert severity.worst("low", None, "critical", "medium") == "critical"


# --------------------------------------------------------------------------- fake OSV + CISA


def debian_record(rid, package, fixed=None, urgency="medium", ecosystems=("Debian:12", "Debian:13"),
                  modified="2026-11-01T00:00:00Z", **extra):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": rid, "modified": modified, "published": "2024-09-03T16:15:00Z", "upstream": [rid[len("DEBIAN-"):]],
        "details": f"Description of {rid[len('DEBIAN-'):]}",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        "affected": [{"package": {"ecosystem": e, "name": package}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                      "ecosystem_specific": {"urgency": urgency}} for e in ecosystems],
        **extra,
    }


class FakeFeeds:
    def __init__(self):
        self.records = {"Debian": {}, "Alpine": {}, "Ubuntu": {}}  # Ubuntu: the "db" container, no records
        self.modified: dict[str, list[tuple[str, str]]] = {"Debian": [], "Alpine": [], "Ubuntu": []}
        self.kev = []
        self.zip_downloads = 0

    def add(self, base, record):
        self.records[base][record["id"]] = record
        self.modified[base].insert(0, (record["modified"], record["id"]))

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "known_exploited" in str(request.url):
            return httpx.Response(200, json={"vulnerabilities": self.kev}, headers={"etag": f'"{len(self.kev)}"'})
        base, _, name = path.strip("/").partition("/")
        base = httpx.URL(f"http://x/{base}").path.strip("/")  # url-decoded
        if base not in self.records:
            return httpx.Response(404)
        if name == "modified_id.csv":
            lines = sorted(self.modified[base], reverse=True)
            return httpx.Response(200, text="".join(f"{ts},{rid}\n" for ts, rid in lines))
        if name == "all.zip":
            self.zip_downloads += 1
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for rid, rec in self.records[base].items():
                    zf.writestr(f"{rid}.json", json.dumps(rec))
            return httpx.Response(200, content=buf.getvalue())
        rid = name.removesuffix(".json")
        rec = self.records[base].get(rid)
        return httpx.Response(200, json=rec) if rec else httpx.Response(404)


@pytest.fixture
def feeds(client, monkeypatch):
    fake = FakeFeeds()
    fake.add("Debian", debian_record("DEBIAN-CVE-2024-6119", "openssl", fixed="3.0.14-1~deb12u2"))
    fake.add("Debian", debian_record("DEBIAN-CVE-2099-0001", "openssl", urgency="unimportant"))  # filtered
    fake.add("Debian", debian_record("DEBIAN-CVE-2099-0002", "curl", urgency="not yet assigned"))  # no fix yet
    fake.add("Debian", debian_record("DEBIAN-CVE-2099-0003", "nginx", fixed="1.22.1-1", modified="2026-10-01T00:00:00Z"))
    fake.add("Debian", debian_record("DEBIAN-CVE-2099-0004", "zlib", fixed="9.9", ecosystems=("Debian:11",)))
    fake.add("Debian", {**debian_record("DSA-5764-1", "openssl", fixed="3.0.14-1~deb12u2")})  # ignored prefix
    fake.add("Alpine", {
        "id": "ALPINE-CVE-2024-6119", "modified": "2026-11-01T00:00:00Z", "upstream": ["CVE-2024-6119"],
        "affected": [{"package": {"ecosystem": "Alpine:v3.20", "name": "openssl"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3.3.0"}, {"fixed": "3.3.3-r0"}]}]}],
    })
    monkeypatch.setattr(sync, "transport", httpx.MockTransport(fake.handler))
    monkeypatch.setenv("LIGHTHOUSE_OSV_URL", "https://osv.test")
    get_settings.cache_clear()
    return fake


def run_worker(engine):
    return WorkerProcess(engine=engine).run_once()


def start_sync(engine, full=False):
    with Session(engine) as s:
        queue.enqueue(s, "cve.sync", {"full": full} if full else {}, dedup_key="cve.sync")
        s.commit()


def findings(engine, host_id):
    with Session(engine) as s:
        return {(f.cve_id, f.package): f for f in s.exec(select(VulnFinding).where(VulnFinding.host_id == host_id))}


@pytest.fixture
def scanned(client, agent_headers, report):
    r = client.post("/api/v1/agent/scan", json=report, headers=agent_headers)
    assert r.status_code == 200
    return r.json()["host_id"]


def test_full_sync_and_matching(client, engine, admin, feeds, scanned, report, agent_headers):
    host_id = scanned
    start_sync(engine)
    run_worker(engine)

    with Session(engine) as s:
        debian = s.get(FeedState, "osv:Debian")
        assert json.loads(debian.ecosystems) == ["Debian:12"]  # only what the fleet runs
        # Debian:13 / Debian:11 rows are not stored, DSA-* is ignored
        assert {a.ecosystem for a in s.exec(select(VulnAffected)).all()} == {"Debian:12", "Alpine:v3.20"}
        assert s.get(Cve, "CVE-2024-6119").details == "Description of CVE-2024-6119"
        app = s.exec(select(Host).where(Host.container_name == "app")).one()

    f = findings(engine, host_id)
    assert set(f) == {("CVE-2024-6119", "openssl"), ("CVE-2099-0002", "curl")}  # unimportant + fixed nginx left out
    assert f[("CVE-2024-6119", "openssl")].fixed_version == "3.0.14-1~deb12u2"
    assert f[("CVE-2024-6119", "openssl")].installed_version == "3.0.13-1~deb12u1"
    assert f[("CVE-2099-0002", "curl")].fixed_version is None
    # Alpine container: libcrypto3 (origin openssl) 3.3.2-r0 < 3.3.3-r0
    fa = findings(engine, app.id)
    assert fa[("CVE-2024-6119", "openssl")].fixed_version == "3.3.3-r0"

    # API views
    rows = client.get("/api/v1/vulns", headers=admin).json()
    assert {r["cve_id"]: r["hosts"] for r in rows} == {"CVE-2024-6119": 2, "CVE-2099-0002": 1}
    assert client.get("/api/v1/vulns?fixable=true&kind=host", headers=admin).json()[0]["cve_id"] == "CVE-2024-6119"
    detail = client.get("/api/v1/vulns/cve-2024-6119", headers=admin).json()
    assert {h["name"] for h in detail["hosts"]} == {"web01", "app"}
    assert {a["id"] for a in detail["advisories"]} == {"DEBIAN-CVE-2024-6119", "ALPINE-CVE-2024-6119"}
    assert "Debian" in detail["links"] and "Alpine" in detail["links"]
    host_rows = client.get(f"/api/v1/hosts/{host_id}/vulns", headers=admin)
    assert host_rows.headers["x-total-count"] == "2"
    assert sum(client.get(f"/api/v1/hosts/{host_id}", headers=admin).json()["vulns"].values()) == 2
    summary = client.get("/api/v1/vulns/summary", headers=admin).json()
    assert summary["total_cves"] == 2 and summary["hosts_affected"] == 2
    assert client.get("/api/v1/vulns/CVE-1999-0001", headers=admin).status_code == 404

    # upgrade: finding disappears, history records it
    report["packages"][0]["version"] = report["packages"][0]["source_version"] = "3.0.14-1~deb12u2"
    report["packages"][1]["version"] = report["packages"][1]["source_version"] = "3.0.14-1~deb12u2"
    client.post("/api/v1/agent/scan", json=report, headers=agent_headers)
    run_worker(engine)
    assert set(findings(engine, host_id)) == {("CVE-2099-0002", "curl")}
    with Session(engine) as s:
        events = s.exec(select(ChangeEvent).where(ChangeEvent.host_id == host_id,
                                                  ChangeEvent.entity_type == "vulnerability")).all()
        assert {(e.entity_key, e.action) for e in events} >= {
            ("CVE-2024-6119:openssl", "added"), ("CVE-2024-6119:openssl", "removed")}


def test_incremental_sync_and_kev(client, engine, admin, feeds, scanned):
    start_sync(engine)
    run_worker(engine)
    assert feeds.zip_downloads == 3  # Debian, Alpine, Ubuntu: first time

    # Debian publishes a fix for curl, withdraws nothing, KEV lists CVE-2024-6119
    feeds.add("Debian", debian_record("DEBIAN-CVE-2099-0002", "curl", fixed="7.88.1-10+deb12u8",
                                      modified="2026-11-20T00:00:00Z"))
    feeds.kev = [{"cveID": "CVE-2024-6119", "dateAdded": "2026-11-21", "dueDate": "2026-12-12",
                  "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "OpenSSL DoS"}]
    start_sync(engine)
    run_worker(engine)
    assert feeds.zip_downloads == 3  # only the changed record was fetched

    f = findings(engine, scanned)
    assert f[("CVE-2099-0002", "curl")].fixed_version == "7.88.1-10+deb12u8"
    rows = client.get("/api/v1/vulns", headers=admin).json()
    assert rows[0]["cve_id"] == "CVE-2024-6119" and rows[0]["kev"] is True  # exploited first
    assert client.get("/api/v1/vulns?kev=true", headers=admin).headers["x-total-count"] == "1"
    detail = client.get("/api/v1/vulns/CVE-2024-6119", headers=admin).json()
    assert detail["kev_ransomware"] is True and detail["kev_name"] == "OpenSSL DoS"

    # record withdrawn -> removed
    withdrawn = debian_record("DEBIAN-CVE-2099-0002", "curl", modified="2026-11-25T00:00:00Z")
    withdrawn["withdrawn"] = "2026-11-25T00:00:00Z"
    feeds.add("Debian", withdrawn)
    start_sync(engine)
    run_worker(engine)
    assert ("CVE-2099-0002", "curl") not in findings(engine, scanned)
    feeds_state = client.get("/api/v1/vulns-feeds", headers=admin).json()
    assert {f["name"] for f in feeds_state["feeds"]} == {"osv:Debian", "osv:Alpine", "osv:Ubuntu", "kev"}
    assert all(f["last_error"] is None for f in feeds_state["feeds"])


def test_new_release_triggers_sync(client, engine, feeds, scanned, report):
    start_sync(engine)
    run_worker(engine)
    # a Debian 13 host appears: its match job loads Debian:13 data first
    reg = client.post("/api/v1/agent/register", json={"machine_id": "f" * 32, "hostname": "trixie"},
                      headers={"X-Enrollment-Key": ENROLL})
    report = {**report, "host": {**report["host"], "machine_id": "f" * 32, "hostname": "trixie",
                                 "os_version_id": "13"}, "containers": []}
    r = client.post("/api/v1/agent/scan", json=report, headers={"Authorization": f"Bearer {reg.json()['token']}"})
    run_worker(engine)
    with Session(engine) as s:
        assert set(json.loads(s.get(FeedState, "osv:Debian").ecosystems)) == {"Debian:12", "Debian:13"}
    assert ("CVE-2024-6119", "openssl") in findings(engine, r.json()["host_id"])


def test_container_kernel_packages_are_ignored(engine, client):
    from lighthouse.models import VulnRecord, VulnRecordCve

    with Session(engine) as s:
        host = Host(kind=HostKind.CONTAINER, container_name="c", os_id="debian", os_version_id="12")
        s.add(host)
        s.add(VulnRecord(id="DEBIAN-CVE-2099-9", ecosystem_base="Debian", severity="high"))
        s.flush()
        s.add(VulnRecordCve(record_id="DEBIAN-CVE-2099-9", cve_id="CVE-2099-9"))
        s.add(Package(host_id=host.id, manager="dpkg", name="linux-libc-dev", version="6.1.1-1", arch="amd64",
                      source_name="linux", source_version="6.1.1-1"))
        s.add(VulnAffected(record_id="DEBIAN-CVE-2099-9", ecosystem="Debian:12", package="linux",
                           ranges=json.dumps({"ranges": [[{"introduced": "0"}]]})))
        s.commit()
        assert compute_findings(s, host) == []  # container: uses the host's kernel
        host.kind = HostKind.HOST
        assert [f["cve_id"] for f in compute_findings(s, host)] == ["CVE-2099-9"]


def test_sync_api_permissions(client, admin, engine, make_viewer_session):
    r = client.post("/api/v1/vulns-feeds/sync", json={"full": True}, headers=admin)
    assert r.status_code == 202 and r.json()["kind"] == "cve.sync" and r.json()["payload"] == {"full": True}
    again = client.post("/api/v1/vulns-feeds/sync", json={}, headers=admin)
    assert again.json()["id"] == r.json()["id"]  # dedup
    viewer = make_viewer_session
    assert viewer.post("/api/v1/vulns-feeds/sync", json={}, headers={"X-Requested-With": "lighthouse"}).status_code == 403
    assert viewer.get("/api/v1/vulns").status_code == 200
    with Session(engine) as s:
        assert len(s.exec(select(Job).where(Job.kind == "cve.sync")).all()) == 1


def test_failed_sync_hidden_after_later_success(engine):
    from datetime import timedelta

    from lighthouse.api.vulns import feed_status
    from lighthouse.models import utcnow

    now = utcnow()
    with Session(engine) as s:
        for base, status, at in [("Debian", "failed", now - timedelta(minutes=20)),
                                 ("Debian", "done", now - timedelta(minutes=5)),
                                 ("Alpine", "failed", now - timedelta(minutes=20))]:
            s.add(Job(kind="cve.sync_ecosystem", payload=json.dumps({"base": base}), status=status,
                      dedup_key=f"cve.sync_ecosystem:{base}", finished_at=at, last_error="kaputt"))
        s.commit()
        failed = [j for j in feed_status(s).jobs if j.status == "failed"]
    assert [j.payload["base"] for j in failed] == ["Alpine"]


def test_sources_cover_supported_distributions():
    assert set(SOURCES) == {"Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux", "Red Hat"}
    assert SOURCES["Red Hat"].keep_ecosystem.match("Red Hat:enterprise_linux:9::baseos")
    assert not SOURCES["Red Hat"].keep_ecosystem.match("Red Hat:rhel_eus:9.4::appstream")
    assert not SOURCES["Ubuntu"].keep_ecosystem.match("Ubuntu:Pro:18.04:LTS")


@pytest.fixture
def make_viewer_session(client, engine):
    from lighthouse.models import User
    from lighthouse.services import auth

    with Session(engine) as s:
        s.add(User(username="leser", role="viewer", password_hash=auth.hash_password("leser-passwort")))
        s.commit()
    viewer = client.__class__(client.app)
    r = viewer.post("/api/v1/auth/login", json={"username": "leser", "password": "leser-passwort"},
                    headers={"X-Requested-With": "lighthouse"})
    assert r.status_code == 200
    return viewer


def test_release_rating_does_not_leak_to_other_releases(engine, client):
    """Debian rates a CVE "unimportant" for 13 but not for 12: the Debian 12 host must still see it."""
    record = debian_record("DEBIAN-CVE-2022-48303", "tar", fixed="1.34+dfsg-1.2+deb12u1", urgency="medium",
                           ecosystems=("Debian:12", "Debian:13"))
    del record["affected"][0]["ecosystem_specific"]  # Debian:12: not rated
    record["affected"][1]["ecosystem_specific"] = {"urgency": "unimportant"}
    parsed = sync.parse_record(record, SOURCES["Debian"])
    assert parsed.record["severity"] == "high"  # from CVSS 7.5, not "negligible"
    assert [a["distro_severity"] for a in parsed.affected] == [None, "negligible"]
    with Session(engine) as s:
        sync.store(s, [parsed])
        s.commit()
        host = Host(kind=HostKind.HOST, hostname="h", os_id="debian", os_version_id="12")
        s.add(host)
        s.flush()
        s.add(Package(host_id=host.id, manager="dpkg", name="tar", version="1.34+dfsg-1.2", arch="amd64",
                      source_name="tar", source_version="1.34+dfsg-1.2"))
        s.commit()
        [f] = compute_findings(s, host)
        assert (f["cve_id"], f["severity"], f["fixed_version"]) == ("CVE-2022-48303", "high", "1.34+dfsg-1.2+deb12u1")
        host.os_version_id = "13"
        assert compute_findings(s, host) == []  # "unimportant" there

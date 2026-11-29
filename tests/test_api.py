import gzip
import json

from conftest import ENROLL, MACHINE_ID


def scan(client, headers, report):
    r = client.post("/api/v1/agent/scan", json=report, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def host_id(client, admin):
    hosts = client.get("/api/v1/hosts", params={"kind": "host"}, headers=admin).json()
    assert len(hosts) == 1
    return hosts[0]["id"]


# ----------------------------------------------------------------------------- auth


def test_register_requires_enrollment_key(client):
    r = client.post("/api/v1/agent/register", json={"machine_id": MACHINE_ID}, headers={"X-Enrollment-Key": "nope"})
    assert r.status_code == 401


def test_register_twice_conflicts_until_revoked(client, admin, agent_headers):
    body = {"machine_id": MACHINE_ID}
    r = client.post("/api/v1/agent/register", json=body, headers={"X-Enrollment-Key": ENROLL})
    assert r.status_code == 409

    hid = host_id(client, admin)
    assert client.post(f"/api/v1/hosts/{hid}/revoke-token", headers=admin).status_code == 200
    # old token no longer works
    assert client.post("/api/v1/agent/scan", json={"host": {}}, headers=agent_headers).status_code == 401
    # re-registration gives the same host a new token
    r = client.post("/api/v1/agent/register", json=body, headers={"X-Enrollment-Key": ENROLL})
    assert r.status_code == 201 and r.json()["host_id"] == hid


def test_scan_requires_token(client, report):
    assert client.post("/api/v1/agent/scan", json=report).status_code == 401
    assert client.post("/api/v1/agent/scan", json=report, headers={"Authorization": "Bearer x"}).status_code == 401


def test_read_api_requires_admin(client):
    assert client.get("/api/v1/hosts").status_code == 401


def test_machine_id_mismatch(client, agent_headers, report):
    report["host"]["machine_id"] = "ffffffffffffffffffffffffffffffff"
    assert client.post("/api/v1/agent/scan", json=report, headers=agent_headers).status_code == 409


# ----------------------------------------------------------------------------- ingest


def test_first_scan_creates_inventory_and_baseline_history(client, admin, agent_headers, report):
    res = scan(client, agent_headers, report)
    assert res["changes"]["package"] == {"added": 4 + 2 + 1}  # host + both containers
    assert res["changes"]["container"] == {"added": 2}

    hid = host_id(client, admin)
    detail = client.get(f"/api/v1/hosts/{hid}", headers=admin).json()
    assert detail["os_pretty_name"] == "Debian GNU/Linux 12 (bookworm)"
    assert detail["counts"]["packages"] == 4
    assert detail["counts"]["cronjobs"] == 2
    assert {c["container_name"] for c in detail["containers"]} == {"app", "db"}
    assert "token_hash" not in detail

    app = next(c for c in detail["containers"] if c["container_name"] == "app")
    assert app["kind"] == "container" and app["parent_id"] == hid and app["os_id"] == "alpine"
    ports = client.get(f"/api/v1/hosts/{app['id']}/ports", headers=admin).json()
    assert ports[0]["port"] == 80 and ports[0]["published_port"] == 8080

    services = client.get(f"/api/v1/hosts/{hid}/services", headers=admin).json()
    assert {s["name"]: s["unit_type"] for s in services}["apt-daily.timer"] == "timer"


def test_second_scan_records_only_changes(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    hid = host_id(client, admin)

    # identical scan (boot_time jitters by a few seconds) -> no changes at all
    report["host"]["boot_time"] = "2026-11-01T03:00:02Z"
    assert scan(client, agent_headers, report)["change_count"] == 0

    # upgrade openssl, remove curl, add a port, change kernel, volatile setting changes
    pk = {p["name"]: p for p in report["packages"]}
    pk["openssl"]["version"] = "3.0.15-1~deb12u1"
    report["packages"] = [p for p in report["packages"] if p["name"] != "curl"]
    report["ports"].append({"protocol": "udp", "bind_address": "0.0.0.0", "port": 51820})
    report["host"]["kernel_release"] = "6.1.0-26-amd64"
    report["settings"]["updates.pending_count"] = "0"
    res = scan(client, agent_headers, report)

    assert res["changes"]["package"] == {"changed": 1, "removed": 1}
    assert res["changes"]["port"] == {"added": 1}
    assert res["changes"]["host"] == {"changed": 1}
    assert "setting" not in res["changes"]  # volatile setting: updated, but not in history

    hist = client.get(f"/api/v1/hosts/{hid}/history", params={"entity_key": "dpkg:openssl:amd64"},
                      headers=admin).json()
    assert [(e["action"], e["old_value"], e["new_value"]) for e in hist] == [
        ("changed", "3.0.13-1~deb12u1", "3.0.15-1~deb12u1"),
        ("added", None, "3.0.13-1~deb12u1"),
    ]
    removed = client.get(f"/api/v1/hosts/{hid}/history", params={"entity_key": "dpkg:curl:amd64"},
                         headers=admin).json()
    assert removed[0]["action"] == "removed"

    settings = {s["key"]: s["value"] for s in client.get(f"/api/v1/hosts/{hid}/settings", headers=admin).json()}
    assert settings["updates.pending_count"] == "0"


def test_section_not_sent_or_failed_is_left_untouched(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    del report["packages"]  # not collected
    report["cronjobs"] = []  # collected, nothing there
    report["errors"] = {"services": "systemctl not found"}
    report["services"] = []
    res = scan(client, agent_headers, report)
    assert res["changes"] == {"cronjob": {"removed": 2}}
    detail = client.get(f"/api/v1/hosts/{hid}", headers=admin).json()
    assert detail["counts"]["packages"] == 4
    assert detail["counts"]["services"] == 3
    assert detail["counts"]["cronjobs"] == 0
    scans = client.get(f"/api/v1/hosts/{hid}/scans", headers=admin).json()
    assert scans[0]["status"] == "partial"


def test_container_removed_and_recreated(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    full = report["containers"]

    report["containers"] = [full[0]]
    res = scan(client, agent_headers, report)
    assert res["changes"] == {"container": {"removed": 1}}
    all_ctr = client.get("/api/v1/hosts", params={"parent_id": hid, "include_inactive": True}, headers=admin).json()
    assert {c["container_name"]: c["is_active"] for c in all_ctr} == {"app": True, "db": False}

    # recreated with a new image and container id -> same row, history of the image change
    full[1]["container_id"] = "ccc333"
    full[1]["image"] = "docker.io/library/mariadb:11.5"
    report["containers"] = full
    res = scan(client, agent_headers, report)
    assert res["changes"]["container"] == {"added": 1}
    db_id = next(c["id"] for c in all_ctr if c["container_name"] == "db")
    hist = client.get(f"/api/v1/hosts/{db_id}/history", params={"entity_key": "image"}, headers=admin).json()
    assert hist[0]["old_value"] == "docker.io/library/mariadb:11"
    assert hist[0]["new_value"] == "docker.io/library/mariadb:11.5"


def test_state_at_point_in_time(client, admin, agent_headers, report, engine):
    from datetime import UTC, datetime

    from sqlmodel import Session, update

    from lighthouse.models import ChangeEvent

    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    # pretend the first scan happened in March
    with Session(engine) as s:
        s.exec(update(ChangeEvent).values(recorded_at=datetime(2026, 3, 1, tzinfo=UTC)))
        s.commit()
    report["packages"][0]["version"] = "3.0.15-1~deb12u1"
    scan(client, agent_headers, report)

    def state(at):
        return client.get(f"/api/v1/hosts/{hid}/history/state", headers=admin, params={
            "entity_type": "package", "entity_key": "dpkg:openssl:amd64", "at": at}).json()

    assert state("2026-02-01T00:00:00")["present"] is False
    assert state("2026-06-01T00:00:00")["value"] == "3.0.13-1~deb12u1"
    assert state("2099-01-01T00:00:00")["value"] == "3.0.15-1~deb12u1"


def test_gzip_body(client, agent_headers, report):
    body = gzip.compress(json.dumps(report).encode())
    r = client.post("/api/v1/agent/scan", content=body, headers={
        **agent_headers, "Content-Type": "application/json", "Content-Encoding": "gzip"})
    assert r.status_code == 200, r.text
    assert r.json()["change_count"] > 0


# ----------------------------------------------------------------------------- queries


def test_cross_host_queries(client, admin, agent_headers, report):
    scan(client, agent_headers, report)

    by_source = client.get("/api/v1/packages", params={"source_name": "openssl"}, headers=admin).json()
    assert {(p["name"], p["kind"]) for p in by_source} == {
        ("openssl", "host"), ("libssl3", "host"), ("libcrypto3", "container")}

    versions = client.get("/api/v1/packages/versions", params={"name": "openssl"}, headers=admin).json()
    assert versions == [{"version": "3.0.13-1~deb12u1", "count": 1}]

    assert client.get("/api/v1/services", params={"name": "nginx"}, headers=admin).json()[0]["hostname"] == "web01"

    p8080 = client.get("/api/v1/ports", params={"port": 8080}, headers=admin).json()
    assert {(p["kind"], p["process_name"]) for p in p8080} == {("host", "docker-proxy"), ("container", None)}

    subnets = {s["cidr"]: s for s in client.get("/api/v1/subnets", headers=admin).json()}
    # loopback and link-local are not assigned to subnets
    assert set(subnets) == {"10.10.1.0/24", "172.17.0.0/16"}
    assert subnets["172.17.0.0/16"]["address_count"] == 2  # docker0 + container

    sid = subnets["10.10.1.0/24"]["id"]
    r = client.patch(f"/api/v1/subnets/{sid}", json={"name": "Server-LAN", "vlan": 10}, headers=admin)
    assert r.json()["name"] == "Server-LAN"
    hosts = client.get(f"/api/v1/subnets/{sid}/hosts", headers=admin).json()
    assert hosts[0]["address"] == "10.10.1.21"


def test_delete_host_cascades(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    assert client.delete(f"/api/v1/hosts/{hid}", headers=admin).status_code == 204
    assert client.get("/api/v1/hosts", params={"include_inactive": True}, headers=admin).json() == []
    assert client.get("/api/v1/packages", params={"like": "ssl"}, headers=admin).json() == []


def test_multiple_installed_versions(client, admin, agent_headers, report):
    """installonly packages (kernels) keep all versions; a single old->new is a 'changed'."""
    k = {"manager": "rpm", "name": "kernel-core", "arch": "x86_64"}
    report["packages"] += [{**k, "version": "6.11.4-301.fc41"}, {**k, "version": "6.11.5-300.fc41"}]
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    pk = client.get(f"/api/v1/hosts/{hid}/packages", params={"name": "kernel-core"}, headers=admin).json()
    assert sorted(p["version"] for p in pk) == ["6.11.4-301.fc41", "6.11.5-300.fc41"]

    # new kernel installed, oldest removed -> one added + one removed... paired as upgrade
    report["packages"] = [p for p in report["packages"] if p.get("version") != "6.11.4-301.fc41"]
    report["packages"].append({**k, "version": "6.11.6-300.fc41"})
    res = scan(client, agent_headers, report)
    assert res["changes"] == {"package": {"changed": 1}}
    hist = client.get(f"/api/v1/hosts/{hid}/history", params={"entity_key": "rpm:kernel-core:x86_64"},
                      headers=admin).json()
    assert (hist[0]["old_value"], hist[0]["new_value"]) == ("6.11.4-301.fc41", "6.11.6-300.fc41")

    # two new kernels at once -> not pairable, recorded as plain added/removed
    report["packages"] = [p for p in report["packages"] if p["name"] != "kernel-core"]
    report["packages"] += [{**k, "version": v} for v in ("6.12.1-200.fc41", "6.12.2-200.fc41")]
    res = scan(client, agent_headers, report)
    assert res["changes"] == {"package": {"added": 2, "removed": 2}}


def test_failed_runtime_keeps_its_containers(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    # podman could not be queried this time: only docker containers reported
    report["containers"] = [c for c in report["containers"] if c["runtime"] == "docker"]
    report["errors"] = {"containers:podman": "podman ps failed"}
    res = scan(client, agent_headers, report)
    assert "container" not in res["changes"]
    ctr = client.get("/api/v1/hosts", params={"parent_id": hid}, headers=admin).json()
    assert {c["container_name"] for c in ctr} == {"app", "db"}


def test_keys_are_case_sensitive(client, admin, agent_headers, report):
    """MariaDB's default collation is case-insensitive; tables use utf8mb4_bin."""
    report["packages"] += [
        {"manager": "pacman", "name": "Perl-Foo", "version": "1.0", "arch": "any"},
        {"manager": "pacman", "name": "perl-foo", "version": "1.0", "arch": "any"},
    ]
    res = scan(client, agent_headers, report)
    assert res["changes"]["package"]["added"] == 9
    assert scan(client, agent_headers, report)["change_count"] == 0


def test_child_list_pagination_and_gzip(client, admin, agent_headers, report):
    report["packages"] += [
        {"manager": "dpkg", "name": f"pkg{i:04d}", "version": "1.0", "arch": "amd64"} for i in range(1200)
    ]
    scan(client, agent_headers, report)
    hid = host_id(client, admin)
    url = f"/api/v1/hosts/{hid}/packages"
    first = client.get(url, headers=admin)
    total = int(first.headers["X-Total-Count"])
    assert total == len(report["packages"]) and len(first.json()) == 500  # default page size
    assert first.headers["Content-Encoding"] == "gzip"
    seen = []
    for offset in range(0, total, 500):
        seen += [p["name"] for p in client.get(url, params={"offset": offset}, headers=admin).json()]
    assert len(seen) == len(set(seen)) == total
    filtered = client.get(url, params={"name": "pkg000"}, headers=admin)
    assert filtered.headers["X-Total-Count"] == "10"


def test_package_version_ranges(client, admin, agent_headers, report):
    """openssl: dpkg 3.0.13-1~deb12u1 on the host (openssl + libssl3), apk 3.3.2-r0 in the container."""
    scan(client, agent_headers, report)

    def find(**params):
        r = client.get("/api/v1/packages", params={"source_name": "openssl", **params}, headers=admin)
        assert r.status_code == 200, r.text
        return [(p["name"], p["version"]) for p in r.json()]

    assert find() == [("libcrypto3", "3.3.2-r0"), ("libssl3", "3.0.13-1~deb12u1"), ("openssl", "3.0.13-1~deb12u1")]
    assert find(version="<3.0.15") == [("libssl3", "3.0.13-1~deb12u1"), ("openssl", "3.0.13-1~deb12u1")]
    assert len(find(version=">=3.0,<3.4")) == 3
    assert find(version="<3.0.13") == []          # revision not compared: 3.0.13-1~deb12u1 == 3.0.13
    assert len(find(version="<=3.0.13")) == 2
    assert len(find(version="<3.0.13-1")) == 2    # ~deb12u1 backport sorts before -1
    assert find(version=">3.0.13", os_id="alpine") == [("libcrypto3", "3.3.2-r0")]
    assert find(version="3.0.13-1~deb12u1") == [("libssl3", "3.0.13-1~deb12u1"), ("openssl", "3.0.13-1~deb12u1")]
    assert find(source_version="<3.0.14") == [("libssl3", "3.0.13-1~deb12u1"), ("openssl", "3.0.13-1~deb12u1")]
    assert find(version="<3.0.15", limit=1) == [("libssl3", "3.0.13-1~deb12u1")]

    bad = client.get("/api/v1/packages", params={"name": "openssl", "version": "<"}, headers=admin)
    assert bad.status_code == 422 and "version" in bad.text

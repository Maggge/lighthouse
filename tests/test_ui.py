"""Endpoints for the web interface (node map, search, OS overview) and the static files."""

import copy

from conftest import ENROLL

OTHER_MACHINE = "fedcba9876543210fedcba9876543210"


def scan(client, headers, report):
    r = client.post("/api/v1/agent/scan", json=report, headers=headers)
    assert r.status_code == 200, r.text


def second_host(client, report):
    """db01 (Rocky) in the same LAN as web01 and with its own docker0 172.17.0.0/16."""
    r = client.post("/api/v1/agent/register", json={"machine_id": OTHER_MACHINE, "hostname": "db01"},
                    headers={"X-Enrollment-Key": ENROLL})
    headers = {"Authorization": f"Bearer {r.json()['token']}"}
    other = copy.deepcopy(report)
    other["host"].update(machine_id=OTHER_MACHINE, hostname="db01", fqdn="db01.example.org",
                         os_id="rocky", os_version_id="9.4", os_pretty_name="Rocky Linux 9.4 (Blue Onyx)")
    other["interfaces"][1]["addresses"] = [{"address": "10.10.1.22", "prefix_len": 24, "scope": "global"}]
    other["packages"] = [{"manager": "rpm", "name": "openssl-libs", "version": "1:3.2.2-6.el9", "arch": "x86_64",
                          "source_name": "openssl"}]
    other["containers"] = []
    scan(client, headers, other)


def test_map(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    second_host(client, report)
    graph = client.get("/api/v1/map", headers=admin).json()
    nodes = {n["id"]: n for n in graph["nodes"]}
    by_label = {}
    for n in graph["nodes"]:
        by_label.setdefault(n["label"], []).append(n)

    assert {n["label"] for n in graph["nodes"] if n["type"] == "host"} == {"web01", "db01"}
    assert {n["label"] for n in graph["nodes"] if n["type"] == "container"} == {"app", "db"}

    # the LAN is shared, docker0's 172.17.0.0/16 exists once per host
    (lan,) = by_label["10.10.1.0/24"]
    assert not lan["local"]
    docker_nets = by_label["172.17.0.0/16"]
    assert len(docker_nets) == 2 and all(n["local"] for n in docker_nets)
    assert {nodes[n["owner"]]["label"] for n in docker_nets} == {"web01", "db01"}

    edges = {(nodes[e["source"]]["label"], nodes[e["target"]]["label"], e["target"]) for e in graph["edges"]}
    lan_members = {src for src, _tgt, target in edges if target == lan["id"]}
    assert lan_members == {"web01", "db01"}
    web_docker = next(n for n in docker_nets if nodes[n["owner"]]["label"] == "web01")
    assert {src for src, _tgt, target in edges if target == web_docker["id"]} == {"web01", "app"}
    # the podman container has no network -> hangs directly on its host
    assert ("db", "web01", "hweb") not in edges
    assert any(e["type"] == "container" and nodes[e["source"]]["label"] == "db" for e in graph["edges"])
    # IPv6 link-local and loopback never create subnets
    assert not any(n["type"] == "subnet" and n["family"] == 6 for n in graph["nodes"])

    hosts_only = client.get("/api/v1/map", params={"containers": False}, headers=admin).json()
    assert not any(n["type"] == "container" for n in hosts_only["nodes"])


def test_search(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    second_host(client, report)

    def search(q):
        r = client.get("/api/v1/search", params={"q": q}, headers=admin)
        assert r.status_code == 200, r.text
        return r.json()

    res = search("WEB")  # case-insensitive
    assert [h["hostname"] for h in res["hosts"]] == ["web01"]

    res = search("openssl")
    assert {(p["name"], p["manager"]) for p in res["packages"]} == {
        ("openssl", "dpkg"), ("libssl3", "dpkg"), ("libcrypto3", "apk"), ("openssl-libs", "rpm")}
    assert res["packages"][0]["name"] == "openssl"  # exact match first

    res = search("mariadb")
    assert [c["container_name"] for c in res["containers"]] == ["db"]
    assert res["containers"][0]["parent_hostname"] == "web01"

    assert [o["os_id"] for o in search("rocky")["os"]] == ["rocky"]
    assert search("bookworm")["os"][0]["hosts"] == 1
    assert search("nginx")["services"][0] == {"name": "nginx.service", "hosts": 2, "active": 2}  # db01 is a copy of web01
    assert {a["address"] for a in search("10.10.1")["addresses"]} == {"10.10.1.21", "10.10.1.22"}
    assert {(p["hostname"], p["port"]) for p in search("443")["ports"]} == {("web01", 443), ("db01", 443)}
    # LIKE wildcards are matched literally
    assert search("%")["packages"] == [] and search("_")["hosts"] == []


def test_os_overview_and_summary(client, admin, agent_headers, report):
    scan(client, agent_headers, report)
    second_host(client, report)
    os_list = {o["os_id"]: o for o in client.get("/api/v1/os", headers=admin).json()}
    assert (os_list["debian"]["hosts"], os_list["debian"]["containers"]) == (1, 0)
    assert (os_list["alpine"]["hosts"], os_list["alpine"]["containers"]) == (0, 1)
    s = client.get("/api/v1/summary", headers=admin).json()
    assert (s["hosts"], s["containers"]) == (2, 2)
    assert s["last_scan"]

    hosts = client.get("/api/v1/hosts", params={"os_id": "rocky", "os_version_id": "9.4"}, headers=admin).json()
    assert [h["hostname"] for h in hosts] == ["db01"]
    assert [h["container_name"] for h in client.get("/api/v1/hosts", params={"q": "MARIADB"}, headers=admin).json()] == ["db"]


def test_ui_endpoints_need_admin(client):
    for path in ("/api/v1/map", "/api/v1/search?q=x", "/api/v1/os", "/api/v1/summary"):
        assert client.get(path).status_code == 401


def test_web_interface_is_served(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"] == "/ui/"
    page = client.get("/ui/")
    assert page.status_code == 200 and "js/main.js" in page.text
    assert page.headers["cache-control"] == "no-cache"
    for path in ("js/main.js", "js/views/map.js", "vendor/vue.esm-browser.prod.js", "vendor/cytoscape.esm.min.js"):
        r = client.get(f"/ui/{path}")
        assert r.status_code == 200, path
        assert "javascript" in r.headers["content-type"], path

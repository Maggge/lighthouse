import copy
from datetime import timedelta

from sqlmodel import Session, select

from conftest import ENROLL
from lighthouse.models import DiscoveredDevice, utcnow

SCAN = {
    "started_at": "2026-11-30T08:00:00Z",
    "duration_ms": 4100,
    "subnets": [{"cidr": "10.10.1.0/24", "interface": "eth0"}],
    "skipped": [{"cidr": "172.16.0.0/16", "reason": "zu groß"}],
    "ports_scanned": 73,
    "addresses_scanned": 253,
    "hosts": [
        {"address": "10.10.1.50", "mac": "aa:bb:cc:00:00:50", "hostname": "printer.example.org",
         "ports": [80, 9100], "found_by": ["arp", "tcp"]},
        {"address": "10.10.1.60", "mac": "aa:bb:cc:00:00:60", "ports": [22], "found_by": ["icmp", "tcp"]},
        {"address": "10.10.1.70", "found_by": ["arp"]},
        {"address": "192.168.99.1", "ports": [80]},  # outside the scanned networks: ignored
    ],
}


def scan_with_network(client, agent_headers, report, scan=SCAN):
    report = copy.deepcopy(report)
    report["network_scan"] = copy.deepcopy(scan)
    r = client.post("/api/v1/agent/scan", json=report, headers=agent_headers)
    assert r.status_code == 200, r.text
    return r.json()["host_id"]


def register_second_host(client, report, address):
    """An inventoried host with ``address``: a device with this address is not unknown."""
    reg = client.post("/api/v1/agent/register", json={"machine_id": "e" * 32, "hostname": "db01"},
                      headers={"X-Enrollment-Key": ENROLL})
    rep = copy.deepcopy(report)
    rep["host"] = {**rep["host"], "machine_id": "e" * 32, "hostname": "db01"}
    rep["containers"] = []
    rep["interfaces"] = [{"name": "eth0", "kind": "physical", "addresses": [{"address": address, "prefix_len": 24}]}]
    client.post("/api/v1/agent/scan", json=rep, headers={"Authorization": f"Bearer {reg.json()['token']}"})


def test_settings_and_agent_config(client, admin, agent_headers, report):
    host_id = client.post("/api/v1/agent/scan", json=report, headers=agent_headers).json()["host_id"]
    assert client.get("/api/v1/agent/config", headers=agent_headers).json() == {
        "network_scan": {"enabled": False, "subnets": [], "ports": []}}

    settings = client.get(f"/api/v1/hosts/{host_id}/network-scan", headers=admin).json()
    assert settings["enabled"] is False
    # eth0 10.10.1.21/24 is suggested, docker0 (local bridge) and loopback are not
    assert [s["cidr"] for s in settings["suggested"]] == ["10.10.1.0/24"]

    url = f"/api/v1/hosts/{host_id}/network-scan"
    for bad in ({"subnets": ["10.0.0.0/16"]}, {"subnets": ["fd00::/64"]}, {"subnets": ["nonsense"]},
                {"ports": [0]}, {"ports": list(range(1, 1500))}):
        r = client.put(url, json={"enabled": True, **bad}, headers=admin)
        assert r.status_code == 400, bad
    r = client.put(url, json={"enabled": True, "subnets": ["10.10.1.7/24", "10.10.2.0/24"], "ports": [443, 22, 22]},
                   headers=admin)
    assert r.status_code == 200
    assert r.json()["subnets"] == ["10.10.1.0/24", "10.10.2.0/24"] and r.json()["updated_by"] == "api-token"
    assert client.get("/api/v1/agent/config", headers=agent_headers).json()["network_scan"] == {
        "enabled": True, "subnets": ["10.10.1.0/24", "10.10.2.0/24"], "ports": [22, 443]}

    container_id = client.get(f"/api/v1/hosts/{host_id}", headers=admin).json()["containers"][0]["id"]
    assert client.put(f"/api/v1/hosts/{container_id}/network-scan", json={"enabled": True},
                      headers=admin).status_code == 400


def test_scan_results_devices_and_map(client, admin, engine, agent_headers, report):
    host_id = scan_with_network(client, agent_headers, report)
    register_second_host(client, report, "10.10.1.60")

    settings = client.get(f"/api/v1/hosts/{host_id}/network-scan", headers=admin).json()
    assert settings["last_duration_ms"] == 4100
    assert settings["last_summary"]["devices"] == 3 and settings["last_summary"]["skipped"][0]["cidr"] == "172.16.0.0/16"

    devices = client.get("/api/v1/devices", headers=admin).json()
    assert [d["address"] for d in devices] == ["10.10.1.50", "10.10.1.70"]  # .60 is db01 now
    printer = devices[0]
    assert printer["ports"] == [80, 9100] and printer["hostname"] == "printer.example.org"
    assert printer["seen_by"] == "web01" and printer["subnet"] == "10.10.1.0/24"
    every = client.get("/api/v1/devices?unknown_only=false", headers=admin).json()
    assert next(d for d in every if d["address"] == "10.10.1.60")["known_host_id"] is not None

    graph = client.get("/api/v1/map", headers=admin).json()
    nodes = {n["id"]: n for n in graph["nodes"]}
    device_nodes = [n for n in graph["nodes"] if n["type"] == "device"]
    assert {n["address"] for n in device_nodes} == {"10.10.1.50", "10.10.1.70"}
    pnode = next(n for n in device_nodes if n["address"] == "10.10.1.50")
    assert pnode["label"] == "printer" and pnode["named"] is False
    edge = next(e for e in graph["edges"] if e["source"] == pnode["id"])
    assert edge["type"] == "device" and nodes[edge["target"]]["label"] == "10.10.1.0/24"
    # the device hangs on the same subnet node as web01
    assert any(e["source"] == f"h{host_id}" and e["target"] == edge["target"] for e in graph["edges"])
    assert not any(n["type"] == "device" for n in client.get("/api/v1/map?devices=false", headers=admin).json()["nodes"])

    # name it, hide the other one
    r = client.patch(f"/api/v1/devices/{printer['id']}", json={"label": "Drucker 2. OG"}, headers=admin)
    assert r.json()["label"] == "Drucker 2. OG"
    other = devices[1]["id"]
    client.patch(f"/api/v1/devices/{other}", json={"ignored": True}, headers=admin)
    device_nodes = [n for n in client.get("/api/v1/map", headers=admin).json()["nodes"] if n["type"] == "device"]
    assert [(n["label"], n["named"]) for n in device_nodes] == [("Drucker 2. OG", True)]

    # search finds devices by address, name and label
    for q in ("10.10.1.5", "printer", "drucker"):
        assert [d["address"] for d in client.get(f"/api/v1/search?q={q}", headers=admin).json()["devices"]] == \
            ["10.10.1.50"], q

    # a second scan keeps the label and updates ports; stale devices disappear from the map
    scan2 = copy.deepcopy(SCAN)
    scan2["hosts"] = [{"address": "10.10.1.50", "ports": [443]}]
    scan_with_network(client, agent_headers, report, scan2)
    dev = client.get("/api/v1/devices", headers=admin).json()[0]
    assert dev["ports"] == [443] and dev["label"] == "Drucker 2. OG" and dev["mac"] == "aa:bb:cc:00:00:50"
    with Session(engine) as s:
        d = s.get(DiscoveredDevice, dev["id"])
        d.last_seen = utcnow() - timedelta(days=30)
        s.add(d)
        s.commit()
    assert client.get("/api/v1/devices", headers=admin).json() == []
    assert len(client.get("/api/v1/devices?include_stale=true", headers=admin).json()) == 1

    assert client.delete(f"/api/v1/devices/{dev['id']}", headers=admin).status_code == 204
    with Session(engine) as s:
        assert s.exec(select(DiscoveredDevice).where(DiscoveredDevice.id == dev["id"])).first() is None


def test_device_changes_need_admin(client, admin, agent_headers, report, engine):
    from lighthouse.models import User
    from lighthouse.services import auth

    scan_with_network(client, agent_headers, report)
    dev_id = client.get("/api/v1/devices", headers=admin).json()[0]["id"]
    with Session(engine) as s:
        s.add(User(username="leser", role="viewer", password_hash=auth.hash_password("leser-passwort")))
        s.commit()
    viewer = client.__class__(client.app)
    csrf = {"X-Requested-With": "lighthouse"}
    viewer.post("/api/v1/auth/login", json={"username": "leser", "password": "leser-passwort"}, headers=csrf)
    assert viewer.get("/api/v1/devices").status_code == 200
    assert viewer.patch(f"/api/v1/devices/{dev_id}", json={"label": "x"}, headers=csrf).status_code == 403
    host_id = client.get("/api/v1/hosts?kind=host", headers=admin).json()[0]["id"]
    assert viewer.put(f"/api/v1/hosts/{host_id}/network-scan", json={"enabled": True}, headers=csrf).status_code == 403

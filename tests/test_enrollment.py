import shutil
import subprocess
from datetime import timedelta

import pytest
from sqlmodel import Session

from conftest import ENROLL, MACHINE_ID
from lighthouse.config import get_settings
from lighthouse.models import EnrollmentToken, utcnow
from lighthouse.services import installer


@pytest.fixture
def install_token(client, admin):
    r = client.post("/api/v1/enrollment-tokens", json={"valid_hours": 2}, headers=admin)
    assert r.status_code == 201, r.text
    return r.json()


def register(client, key, machine_id=MACHINE_ID, hostname="web01"):
    return client.post("/api/v1/agent/register", json={"machine_id": machine_id, "hostname": hostname},
                       headers={"X-Enrollment-Key": key})


def test_create_token_returns_command(install_token):
    t = install_token
    assert t["token"].startswith("lhe_") and len(t["token"]) > 30
    assert t["install_url"] == "http://testserver/api/v1/agent/install.sh"
    assert t["commands"]["curl"] == f"curl -fsSL http://testserver/api/v1/agent/install.sh | sudo sh -s -- {t['token']}"
    assert t["commands"]["wget"].startswith("wget -qO- http://testserver/api/v1/agent/install.sh | sudo sh -s -- ")
    assert t["hosts"] == [] and t["use_count"] == 0 and not t["expired"]


def test_public_url_is_used(client, admin, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_PUBLIC_URL", "https://lighthouse.example.org/")
    get_settings.cache_clear()
    r = client.post("/api/v1/enrollment-tokens", json={}, headers=admin)
    assert r.json()["install_url"] == "https://lighthouse.example.org/api/v1/agent/install.sh"
    script = client.get("/api/v1/agent/install.sh").text
    assert "SERVER_URL=https://lighthouse.example.org\n" in script


def test_tokens_are_admin_only(client):
    assert client.post("/api/v1/enrollment-tokens", json={}).status_code == 401
    assert client.get("/api/v1/enrollment-tokens/1").status_code == 401


def test_register_with_install_token_and_feedback(client, admin, install_token, report):
    status_url = f"/api/v1/enrollment-tokens/{install_token['id']}"
    r = register(client, install_token["token"])
    assert r.status_code == 201, r.text
    s = client.get(status_url, headers=admin).json()
    assert s["use_count"] == 1
    [host] = s["hosts"]
    assert host["hostname"] == "web01" and host["new"] is True and host["last_scan_at"] is None

    r = client.post("/api/v1/agent/scan", json=report, headers={"Authorization": f"Bearer {r.json()['token']}"})
    assert r.status_code == 200
    [host] = client.get(status_url, headers=admin).json()["hosts"]
    assert host["last_scan_at"] and host["package_count"] == 4 and host["container_count"] == 2
    assert host["os_pretty_name"] == "Debian GNU/Linux 12 (bookworm)"


def test_existing_host_rerun_is_linked(client, admin, agent_headers, install_token, report):
    """Installer run again on a registered host: the scan carries the install token."""
    r = client.post("/api/v1/agent/scan", json=report,
                    headers={**agent_headers, "X-Enrollment-Key": install_token["token"]})
    assert r.status_code == 200
    [host] = client.get(f"/api/v1/enrollment-tokens/{install_token['id']}", headers=admin).json()["hosts"]
    assert host["new"] is False and host["last_scan_at"]
    # an invalid key on the scan is ignored, the scan itself is authenticated by the host token
    r = client.post("/api/v1/agent/scan", json=report, headers={**agent_headers, "X-Enrollment-Key": "lhe_nope"})
    assert r.status_code == 200


def test_already_registered_host_is_reported(client, admin, agent_headers, install_token):
    status_url = f"/api/v1/enrollment-tokens/{install_token['id']}"
    r = register(client, install_token["token"])
    assert r.status_code == 409
    s = client.get(status_url, headers=admin).json()
    assert s["rejected"]["hostname"] == "web01" and s["hosts"] == []

    # admin revokes the host token in the UI, the installer is run again
    host_id = s["rejected"]["host_id"]
    assert client.post(f"/api/v1/hosts/{host_id}/revoke-token", headers=admin).status_code == 200
    assert register(client, install_token["token"]).status_code == 201
    s = client.get(status_url, headers=admin).json()
    assert s["rejected"] is None and s["hosts"][0]["host_id"] == host_id


def test_expired_and_revoked_tokens(client, admin, engine, install_token):
    assert client.delete(f"/api/v1/enrollment-tokens/{install_token['id']}", headers=admin).json()["revoked"]
    assert register(client, install_token["token"]).status_code == 401

    second = client.post("/api/v1/enrollment-tokens", json={}, headers=admin).json()
    with Session(engine) as s:
        tok = s.get(EnrollmentToken, second["id"])
        tok.expires_at = utcnow() - timedelta(seconds=1)
        s.add(tok)
        s.commit()
    assert register(client, second["token"]).status_code == 401
    assert client.get(f"/api/v1/enrollment-tokens/{second['id']}", headers=admin).json()["expired"] is True


def test_global_enrollment_key(client, monkeypatch):
    assert register(client, ENROLL).status_code == 201
    monkeypatch.setenv("LIGHTHOUSE_ENROLLMENT_KEY", "")
    get_settings.cache_clear()
    # disabled: an empty configured key must not match anything
    assert register(client, ENROLL, machine_id="f" * 32).status_code == 401
    r = client.post("/api/v1/agent/register", json={"machine_id": "e" * 32}, headers={"X-Enrollment-Key": ""})
    assert r.status_code == 401


def test_install_script(client):
    r = client.get("/api/v1/agent/install.sh")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/x-shellscript")
    script = r.text
    assert script.startswith("#!/bin/sh\n") and script.rstrip().endswith('main "$@"')
    assert "SERVER_URL=http://testserver\n" in script
    agent = client.get("/api/v1/agent/lighthouse_agent.py").text
    assert agent == installer.agent_file("lighthouse_agent.py")
    assert agent in script  # embedded verbatim
    for shell in ("dash", "bash", "busybox"):
        if shutil.which(shell):
            cmd = [shell, "sh", "-n"] if shell == "busybox" else [shell, "-n"]
            subprocess.run(cmd, input=script.encode(), check=True)


def test_install_script_rejects_odd_urls():
    with pytest.raises(ValueError):
        installer.render_install_script("http://evil'; rm -rf /")
    assert "SERVER_URL='http://h/p%20q'" not in installer.render_install_script("http://h/p%20q")


def test_agent_release_is_announced(client, agent_headers, monkeypatch):
    import hashlib

    from lighthouse.config import get_settings

    source = client.get("/api/v1/agent/lighthouse_agent.py").content
    release = client.get("/api/v1/agent/poll", headers=agent_headers).json()["agent"]
    assert release["sha256"] == hashlib.sha256(source).hexdigest()
    assert f'AGENT_VERSION = "{release["version"]}"'.encode() in source
    assert client.get("/api/v1/agent/config", headers=agent_headers).json()["agent"] == release
    monkeypatch.setenv("LIGHTHOUSE_AGENT_AUTO_UPDATE", "false")
    get_settings.cache_clear()
    assert client.get("/api/v1/agent/poll", headers=agent_headers).json()["agent"] is None
    get_settings.cache_clear()

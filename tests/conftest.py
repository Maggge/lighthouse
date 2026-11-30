import copy
import os

import pytest
from fastapi.testclient import TestClient
from sqlmodel import SQLModel

import lighthouse.models  # noqa: F401
from lighthouse import db
from lighthouse.config import get_settings

ENROLL = "test-enroll"
ADMIN = "test-admin"


@pytest.fixture
def engine(tmp_path):
    # Run the suite against MariaDB with LIGHTHOUSE_TEST_DATABASE_URL=mysql+pymysql://...
    url = os.environ.get("LIGHTHOUSE_TEST_DATABASE_URL") or f"sqlite:///{tmp_path}/test.db"
    eng = db.make_engine(url)
    SQLModel.metadata.drop_all(eng)
    SQLModel.metadata.create_all(eng)
    yield eng
    SQLModel.metadata.drop_all(eng)
    eng.dispose()


@pytest.fixture
def client(engine, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_ENROLLMENT_KEY", ENROLL)
    monkeypatch.setenv("LIGHTHOUSE_ADMIN_TOKEN", ADMIN)
    monkeypatch.setenv("LIGHTHOUSE_CVE_SYNC_HOURS", "0")  # no scheduled downloads in tests
    get_settings.cache_clear()
    db.set_engine(engine)
    from lighthouse.main import app

    with TestClient(app) as c:
        yield c
    get_settings.cache_clear()


@pytest.fixture
def admin():
    return {"Authorization": f"Bearer {ADMIN}"}


MACHINE_ID = "0123456789abcdef0123456789abcdef"

BASE_REPORT = {
    "agent_version": "0.1.0",
    "collected_at": "2026-11-28T08:00:00Z",
    "duration_ms": 1234,
    "host": {
        "machine_id": MACHINE_ID,
        "hostname": "web01",
        "fqdn": "web01.example.org",
        "os_id": "debian",
        "os_version_id": "12",
        "os_name": "Debian GNU/Linux",
        "os_pretty_name": "Debian GNU/Linux 12 (bookworm)",
        "os_codename": "bookworm",
        "kernel_release": "6.1.0-25-amd64",
        "kernel_version": "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3",
        "architecture": "x86_64",
        "virtualization": "kvm",
        "boot_time": "2026-11-01T03:00:00Z",
    },
    "packages": [
        {"manager": "dpkg", "name": "openssl", "version": "3.0.13-1~deb12u1", "arch": "amd64",
         "source_name": "openssl", "source_version": "3.0.13-1~deb12u1"},
        {"manager": "dpkg", "name": "libssl3", "version": "3.0.13-1~deb12u1", "arch": "amd64",
         "source_name": "openssl", "source_version": "3.0.13-1~deb12u1"},
        {"manager": "dpkg", "name": "nginx", "version": "1.22.1-9", "arch": "amd64", "source_name": "nginx"},
        {"manager": "dpkg", "name": "curl", "version": "7.88.1-10+deb12u7", "arch": "amd64", "source_name": "curl"},
    ],
    "services": [
        {"name": "nginx.service", "description": "A high performance web server", "load_state": "loaded",
         "active_state": "active", "sub_state": "running", "unit_file_state": "enabled",
         "exec_path": "/usr/sbin/nginx", "package_name": "nginx"},
        {"name": "ssh.service", "load_state": "loaded", "active_state": "active", "sub_state": "running",
         "unit_file_state": "enabled"},
        {"name": "apt-daily.timer", "load_state": "loaded", "active_state": "active", "sub_state": "waiting",
         "unit_file_state": "enabled"},
    ],
    "cronjobs": [
        {"source": "/etc/cron.d/certbot", "user": "root", "schedule": "0 */12 * * *",
         "command": "test -x /usr/bin/certbot && certbot -q renew"},
        {"source": "crontab:www-data", "user": "www-data", "schedule": "*/5 * * * *",
         "command": "php /var/www/cron.php"},
    ],
    "settings": {
        "updates.auto_enabled": "true",
        "updates.mechanism": "unattended-upgrades",
        "updates.pending_count": "3",
        "system.reboot_required": "false",
        "ssh.permit_root_login": "no",
    },
    "interfaces": [
        {"name": "lo", "state": "unknown", "mtu": 65536, "kind": "loopback",
         "addresses": [{"address": "127.0.0.1", "prefix_len": 8, "scope": "host"},
                       {"address": "::1", "prefix_len": 128, "scope": "host"}]},
        {"name": "eth0", "mac": "52:54:00:12:34:56", "state": "up", "mtu": 1500, "kind": "physical",
         "addresses": [{"address": "10.10.1.21", "prefix_len": 24, "scope": "global"},
                       {"address": "fe80::5054:ff:fe12:3456%eth0", "prefix_len": 64, "scope": "link"}]},
        {"name": "docker0", "mac": "02:42:ac:11:00:01", "state": "up", "mtu": 1500, "kind": "bridge",
         "addresses": [{"address": "172.17.0.1", "prefix_len": 16, "scope": "global"}]},
    ],
    "ports": [
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 22, "process_name": "sshd",
         "service_name": "ssh.service"},
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 443, "process_name": "nginx",
         "service_name": "nginx.service"},
        {"protocol": "tcp", "bind_address": "0.0.0.0", "port": 8080, "process_name": "docker-proxy"},
    ],
    "containers": [
        {
            "runtime": "docker", "name": "app", "container_id": "aaa111", "image": "registry/app:1.4",
            "image_id": "sha256:111", "state": "running",
            "host": {"hostname": "app", "os_id": "alpine", "os_version_id": "3.20.3",
                     "os_pretty_name": "Alpine Linux v3.20"},
            "packages": [
                {"manager": "apk", "name": "musl", "version": "1.2.5-r0", "arch": "x86_64", "source_name": "musl"},
                {"manager": "apk", "name": "libcrypto3", "version": "3.3.2-r0", "arch": "x86_64",
                 "source_name": "openssl"},
            ],
            "interfaces": [{"name": "bridge", "kind": "container-network",
                            "addresses": [{"address": "172.17.0.2", "prefix_len": 16}]}],
            "ports": [{"protocol": "tcp", "port": 80, "published_address": "0.0.0.0", "published_port": 8080}],
        },
        {
            "runtime": "podman", "name": "db", "container_id": "bbb222", "image": "docker.io/library/mariadb:11",
            "state": "running", "rootless": True,
            "host": {"os_id": "ubuntu", "os_version_id": "24.04"},
            "packages": [{"manager": "dpkg", "name": "mariadb-server", "version": "1:11.4.3+maria~ubu2404",
                          "arch": "amd64"}],
            "ports": [{"protocol": "tcp", "port": 3306}],
        },
    ],
}


@pytest.fixture
def report():
    return copy.deepcopy(BASE_REPORT)


@pytest.fixture
def agent_headers(client):
    r = client.post("/api/v1/agent/register", json={"machine_id": MACHINE_ID, "hostname": "web01"},
                    headers={"X-Enrollment-Key": ENROLL})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}

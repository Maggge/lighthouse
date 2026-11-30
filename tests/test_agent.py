"""Parser tests for the agent against fake root filesystems (Debian, Alpine, Arch, RPM output)."""

import os
import textwrap

import pytest

import lighthouse_agent as agent
from lighthouse.schemas.report import ContainerReport


def write(root, path, content, mode=0o644):
    full = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as fh:
        fh.write(textwrap.dedent(content).lstrip("\n"))
    os.chmod(full, mode)


@pytest.fixture
def debian_root(tmp_path):
    root = str(tmp_path)
    write(root, "/etc/os-release", '''
        PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
        NAME="Debian GNU/Linux"
        VERSION_ID="12"
        VERSION_CODENAME=bookworm
        ID=debian
    ''')
    write(root, "/var/lib/dpkg/status", '''
        Package: libssl3
        Status: install ok installed
        Architecture: amd64
        Source: openssl
        Version: 3.0.15-1~deb12u1
        Description: Secure Sockets Layer toolkit
         multi-line description

        Package: libc-bin
        Status: install ok installed
        Architecture: amd64
        Source: glibc (2.36-9+deb12u8)
        Version: 2.36-9+deb12u8+b1

        Package: old-removed
        Status: deinstall ok config-files
        Architecture: amd64
        Version: 1.0
    ''')
    write(root, "/etc/crontab", '''
        SHELL=/bin/sh
        # m h dom mon dow user  command
        17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly
    ''')
    write(root, "/etc/cron.d/certbot", "0 */12 * * * root certbot -q renew\n@reboot root /usr/local/bin/boot.sh\n")
    write(root, "/var/spool/cron/crontabs/www-data", "MAILTO=x@example.org\n*/5 * * * * php /var/www/cron.php\n")
    write(root, "/etc/cron.daily/logrotate", "#!/bin/sh\n", mode=0o755)
    write(root, "/etc/cron.daily/.placeholder", "", mode=0o644)
    return root


def test_os_release(debian_root):
    facts = agent.parse_os_release(debian_root)
    assert facts["os_id"] == "debian"
    assert facts["os_version_id"] == "12"
    assert facts["os_codename"] == "bookworm"


def test_dpkg(debian_root):
    pkgs = {p["name"]: p for p in agent.packages_dpkg(debian_root)}
    assert set(pkgs) == {"libssl3", "libc-bin"}
    assert pkgs["libssl3"]["source_name"] == "openssl"
    assert pkgs["libssl3"]["source_version"] == "3.0.15-1~deb12u1"
    assert pkgs["libc-bin"]["source_name"] == "glibc"
    assert pkgs["libc-bin"]["source_version"] == "2.36-9+deb12u8"
    assert pkgs["libc-bin"]["version"] == "2.36-9+deb12u8+b1"


def test_cron(debian_root):
    jobs = agent.collect_cron(debian_root)
    by_source = {(j["source"], j["schedule"]): j for j in jobs}
    assert by_source[("/etc/crontab", "17 * * * *")]["user"] == "root"
    assert by_source[("/etc/cron.d/certbot", "0 */12 * * *")]["command"] == "certbot -q renew"
    assert by_source[("/etc/cron.d/certbot", "@reboot")]["command"] == "/usr/local/bin/boot.sh"
    www = by_source[("crontab:www-data", "*/5 * * * *")]
    assert www["user"] == "www-data" and www["command"] == "php /var/www/cron.php"
    assert ("/etc/cron.daily/logrotate", "@daily") in by_source
    assert len(jobs) == 5  # env lines, comments and dotfiles skipped


def test_apk(tmp_path):
    root = str(tmp_path)
    write(root, "/lib/apk/db/installed", '''
        C:Q1abc=
        P:libcrypto3
        V:3.3.2-r0
        A:x86_64
        o:openssl
        m:Natanael Copa <ncopa@alpinelinux.org>
        t:1725534848

        P:musl
        V:1.2.5-r0
        A:x86_64
        o:musl
    ''')
    pkgs = {p["name"]: p for p in agent.collect_packages(root)}
    assert pkgs["libcrypto3"]["source_name"] == "openssl"
    assert pkgs["libcrypto3"]["installed_at"].startswith("2024-09-05")
    assert pkgs["musl"]["version"] == "1.2.5-r0"


def test_pacman(tmp_path):
    root = str(tmp_path)
    write(root, "/var/lib/pacman/local/openssl-3.4.0-1/desc", '''
        %NAME%
        openssl

        %VERSION%
        3.4.0-1

        %BASE%
        openssl

        %ARCH%
        x86_64

        %INSTALLDATE%
        1730000000
    ''')
    pkgs = agent.collect_packages(root)
    assert pkgs == [{
        "manager": "pacman", "name": "openssl", "version": "3.4.0-1", "arch": "x86_64",
        "source_name": "openssl", "source_version": "3.4.0-1", "origin": None,
        "installed_at": "2024-10-27T03:33:20+00:00",
    }]


def test_rpm_output():
    out = (
        "openssl-libs\t1:3.2.2-9.el10\tx86_64\topenssl-3.2.2-9.el10.src.rpm\tRocky Enterprise Software Foundation\t1730000000\n"
        "gpg-pubkey\t5a6340b3-6229229e\t(none)\t(none)\t(none)\t1730000000\n"
        "tzdata\t2024a-1.el10\tnoarch\ttzdata-2024a-1.el10.src.rpm\t(none)\t1730000000\n"
    )
    pkgs = {p["name"]: p for p in agent.parse_rpm_output(out)}
    assert set(pkgs) == {"openssl-libs", "tzdata"}
    assert pkgs["openssl-libs"]["version"] == "1:3.2.2-9.el10"
    assert pkgs["openssl-libs"]["source_name"] == "openssl"
    assert pkgs["openssl-libs"]["source_version"] == "3.2.2-9.el10"
    assert pkgs["tzdata"]["origin"] is None


def test_no_package_db(tmp_path):
    assert agent.collect_packages(str(tmp_path)) == []


def test_stopped_container_report_matches_server_schema():
    inspect = {
        "Id": "abc123", "Name": "/web", "Image": "sha256:111",
        "Config": {"Image": "nginx:1.27", "Hostname": "web"},
        "State": {"Status": "exited", "Running": False, "Pid": 0},
        "NetworkSettings": {
            "Networks": {"bridge": {"IPAddress": "", "IPPrefixLen": 0, "MacAddress": ""}},
            "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}],
                      "443/tcp": None},
        },
    }
    rep = agent._container_inventory(inspect, agent.Runtime("docker", ["docker"], rootless=False))
    assert rep["name"] == "web" and rep["state"] == "exited" and rep["image"] == "nginx:1.27"
    # stopped: packages/interfaces not collected -> server keeps the last known values
    assert "packages" not in rep and "interfaces" not in rep
    assert sorted((p["port"], p["published_port"]) for p in rep["ports"]) == [(80, 8080), (443, None)]
    parsed = ContainerReport.model_validate(rep)
    assert parsed.packages is None


def test_split_addr():
    assert agent._split_addr("0.0.0.0:22") == ("0.0.0.0", "22")
    assert agent._split_addr("[::]:443") == ("::", "443")
    assert agent._split_addr("127.0.0.53%lo:53") == ("127.0.0.53", "53")
    assert agent._split_addr("[fe80::1%eth0]:546") == ("fe80::1", "546")
    assert agent._split_addr("*:5353") == ("*", "5353")


SS_OUTPUT = """\
tcp   LISTEN 0 4096   127.0.0.53%lo:53     0.0.0.0:* users:(("systemd-resolve",pid=1,fd=1))
tcp   LISTEN 0 128    127.0.0.1:631        0.0.0.0:* users:(("cupsd",pid=2,fd=1))
tcp   LISTEN 0 511    127.0.0.1:43029      0.0.0.0:* users:(("code",pid=3,fd=1))
tcp   LISTEN 0 511    [::1]:39479          [::]:*    users:(("claude",pid=4,fd=1))
tcp   LISTEN 0 4096   0.0.0.0:45000        0.0.0.0:* users:(("app",pid=5,fd=1))
udp   UNCONN 0 0      127.0.0.1:323        0.0.0.0:* users:(("chronyd",pid=6,fd=1))
"""


def test_ports_skip_ephemeral_loopback(monkeypatch):
    monkeypatch.setattr(agent, "run", lambda cmd, **kw: SS_OUTPUT)
    monkeypatch.setattr(agent, "_pid_unit", lambda pid: None)
    monkeypatch.setattr(agent, "ephemeral_port_range", lambda: (32768, 60999))

    ports = {(p["bind_address"], p["port"]) for p in agent.collect_ports()}
    # fixed loopback services and ephemeral ports on all addresses stay
    assert ports == {("127.0.0.53", 53), ("127.0.0.1", 631), ("0.0.0.0", 45000), ("127.0.0.1", 323)}

    everything = {(p["bind_address"], p["port"]) for p in agent.collect_ports(ignore_ephemeral_loopback=False)}
    assert {("127.0.0.1", 43029), ("::1", 39479)} <= everything


# --------------------------------------------------------------------------- network scan

def test_scan_targets_auto_and_explicit():
    interfaces = [
        {"name": "lo", "addresses": [{"address": "127.0.0.1", "prefix_len": 8, "scope": "host"}]},
        {"name": "eth0", "addresses": [{"address": "10.10.1.21", "prefix_len": 24, "scope": "global"},
                                       {"address": "fe80::1", "prefix_len": 64, "scope": "link"}]},
        {"name": "eth1", "addresses": [{"address": "172.20.5.9", "prefix_len": 16, "scope": "global"}]},
        {"name": "docker0", "addresses": [{"address": "172.17.0.1", "prefix_len": 16, "scope": "global"}]},
        {"name": "br-0123456789ab", "addresses": [{"address": "172.18.0.1", "prefix_len": 24, "scope": "global"}]},
        {"name": "wg0", "addresses": [{"address": "10.99.0.2", "prefix_len": 24, "scope": "global"}]},
    ]
    targets, skipped = agent.scan_targets(interfaces, None, [])
    assert [(str(n), i) for n, i in targets] == [("10.10.1.0/24", "eth0")]
    assert skipped[0]["cidr"] == "172.20.0.0/16" and "zu groß" in skipped[0]["reason"]

    targets, skipped = agent.scan_targets(interfaces, ["192.168.5.17/24", "bogus", "10.0.0.0/22", "10.1.0.0/22",
                                                        "10.2.0.0/22", "10.3.0.0/22", "10.4.0.0/22"], [])
    assert [str(n) for n, _ in targets] == ["192.168.5.0/24", "10.0.0.0/22", "10.1.0.0/22", "10.2.0.0/22"]
    assert {s["cidr"] for s in skipped} == {"bogus", "10.3.0.0/22", "10.4.0.0/22"}  # 4096 address limit


def test_icmp_checksum():
    # echo request, id 1, seq 1, no payload: well-known checksum 0xf7fd
    assert agent._checksum(bytes([8, 0, 0, 0, 0, 1, 0, 1])) == 0xF7FD


def test_arp_table(monkeypatch):
    text = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.30.1     0x1         0x2         AA:bb:cc:dd:ee:01     *        eth0\n"
        "192.168.30.7     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    monkeypatch.setattr(agent, "read_file", lambda path, default=None: text if path == "/proc/net/arp" else default)
    assert agent.arp_table() == {"192.168.30.1": "aa:bb:cc:dd:ee:01"}


def test_network_scan_on_loopback():
    import socket as s

    # 127.0.0.2: local on Linux, but not the scanner's own source address (127.0.0.1 is skipped)
    server = s.socket()
    server.bind(("127.0.0.2", 0))
    server.listen(16)
    open_port = server.getsockname()[1]
    closed = s.socket()
    closed.bind(("127.0.0.2", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    try:
        result = agent.network_scan([], [], ["127.0.0.2/32"], ports=[open_port, closed_port])
        assert agent.network_scan([], [], ["127.0.0.1/32"], ports=[open_port])["hosts"] == []  # ourselves
    finally:
        server.close()
    [host] = result["hosts"]
    # other services on this machine may listen on all addresses (e.g. a dev server on 5000)
    assert host["address"] == "127.0.0.2" and open_port in host["ports"] and closed_port not in host["ports"]
    assert "tcp" in host["found_by"] or "icmp" in host["found_by"]
    assert result["subnets"] == [{"cidr": "127.0.0.2/32", "interface": None}]
    assert result["addresses_scanned"] == 1 and result["ports_scanned"] == 2


def test_server_config_is_cached(tmp_path):
    class FakeClient:
        def __init__(self, answer):
            self.answer = answer

        def get(self, path, headers, attempts=1):
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

    cache = str(tmp_path / "server-config.json")
    cfg = {"network_scan": {"enabled": True, "subnets": [], "ports": []}}
    assert agent.server_config(FakeClient((200, cfg)), "t", cache) == cfg
    # server unreachable: last known configuration
    assert agent.server_config(FakeClient(RuntimeError("down")), "t", cache) == cfg
    assert agent.server_config(FakeClient((404, "not found")), "t", str(tmp_path / "none.json")) == {}


def test_local_address_for():
    import ipaddress

    assert agent.local_address_for(ipaddress.ip_network("127.0.0.0/24")) == "127.0.0.1"
    assert agent.local_address_for(ipaddress.ip_network("192.0.2.0/24")) is None  # TEST-NET: not ours


class FakeServer:
    """Stands in for agent.Client: answers poll/config/scan, records the calls."""

    def __init__(self, wants_scan):
        self.wants_scan = wants_scan
        self.calls = []

    def __call__(self, cfg):
        return self

    def get(self, path, headers, attempts=1):
        self.calls.append(("GET", path))
        if path == "/api/v1/agent/poll":
            return 200, {"scan": self.wants_scan, "reason": "Prüfung von Update #7"}
        return 200, {"network_scan": {"enabled": False}}

    def post(self, path, payload, headers):
        self.calls.append(("POST", path))
        return 200, {"scan_id": 1, "change_count": 0, "changes": {}}


@pytest.fixture
def agent_conf(tmp_path, monkeypatch):
    token = tmp_path / "state" / "token"
    token.parent.mkdir()
    token.write_text("lh_test\n")
    conf = tmp_path / "agent.conf"
    conf.write_text(f"[agent]\nserver_url = https://lighthouse.test\ntoken_file = {token}\n")
    collected = []
    monkeypatch.setattr(agent, "build_report", lambda cfg, containers: collected.append(1) or {
        "packages": [], "services": [], "containers": [], "errors": {}, "duration_ms": 1})
    return str(conf), collected


@pytest.mark.parametrize("wants_scan", [False, True])
def test_poll_scans_only_on_request(agent_conf, monkeypatch, wants_scan):
    conf, collected = agent_conf
    server = FakeServer(wants_scan)
    monkeypatch.setattr(agent, "Client", server)
    assert agent.main(["-c", conf, "--poll"]) == 0
    if wants_scan:
        assert collected == [1] and ("POST", "/api/v1/agent/scan") in server.calls
    else:
        assert collected == [] and server.calls == [("GET", "/api/v1/agent/poll")]


def test_poll_can_be_disabled(agent_conf, monkeypatch):
    conf, collected = agent_conf
    with open(conf, "a") as fh:
        fh.write("poll = false\n")
    server = FakeServer(True)
    monkeypatch.setattr(agent, "Client", server)
    assert agent.main(["-c", conf, "--poll"]) == 0
    assert server.calls == [] and collected == []


def test_lock_prevents_parallel_runs(agent_conf, monkeypatch, tmp_path):
    conf, collected = agent_conf
    server = FakeServer(True)
    monkeypatch.setattr(agent, "Client", server)
    held = agent.acquire_lock(str(tmp_path / "state" / "agent.lock"))
    assert held not in (None, True)
    assert agent.main(["-c", conf]) == 0  # another run in progress: nothing done
    assert server.calls == [] and collected == []
    held.close()
    assert agent.main(["-c", conf]) == 0
    assert collected == [1]


def test_installer_sets_up_the_poll_timer():
    from lighthouse.services.installer import render_install_script

    script = render_install_script("https://lighthouse.test")
    assert "/etc/systemd/system/lighthouse-agent-poll.timer" in script
    assert "OnUnitActiveSec=5min" in script and "systemctl enable --now lighthouse-agent-poll.timer" in script
    assert "/etc/cron.d/lighthouse-agent-poll" in script and "/etc/periodic/15min/lighthouse-agent-poll" in script


# --------------------------------------------------------------------------- self update

def new_agent(version="9.9.0", extra=""):
    return ('AGENT_VERSION = "{}"\n{}print("new agent")\n'.format(version, extra)).encode()


class UpdateServer:
    def __init__(self, data):
        self.data = data
        self.downloads = 0

    def download(self, path, headers=None):
        self.downloads += 1
        return 200, self.data


def release_for(data, version="9.9.0"):
    import hashlib
    return {"version": version, "sha256": hashlib.sha256(data).hexdigest(), "url": "/api/v1/agent/lighthouse_agent.py"}


@pytest.fixture
def installed(tmp_path, monkeypatch):
    """An installed agent file, its config and a recorder for the restart."""
    target = tmp_path / "lib" / "lighthouse_agent.py"
    target.parent.mkdir()
    target.write_text('AGENT_VERSION = "0.0.1"\n')
    (tmp_path / "state").mkdir()
    cfg = agent.load_config(None, {"token_file": str(tmp_path / "state" / "token")})
    restarts = []
    monkeypatch.setattr(agent, "reexec", lambda path, argv: restarts.append((path, argv)))
    return target, cfg, restarts


def test_self_update_replaces_and_restarts(installed):
    target, cfg, restarts = installed
    data = new_agent()
    server = UpdateServer(data)
    assert agent.self_update(server, cfg, release_for(data), ["--poll"], path=str(target)) is True
    assert target.read_bytes() == data and target.stat().st_mode & 0o777 == 0o755
    assert restarts == [(str(target), ["--poll"])]
    assert not (target.parent / "lighthouse_agent.py.new").exists()


@pytest.mark.parametrize("case", ["checksum", "syntax", "version"])
def test_self_update_rejects_bad_downloads(installed, case):
    target, cfg, restarts = installed
    good = new_agent()
    data = {"checksum": good, "syntax": new_agent(extra="def broken(:\n"), "version": new_agent("9.8.0")}[case]
    release = release_for(good if case == "checksum" else data)
    if case == "checksum":
        data = good + b"# tampered\n"
    server = UpdateServer(data)
    assert agent.self_update(server, cfg, release, [], path=str(target)) is False
    assert target.read_text() == 'AGENT_VERSION = "0.0.1"\n' and restarts == []
    # the same version is not downloaded again for a while
    agent.self_update(server, cfg, release, [], path=str(target))
    assert server.downloads == 1


def test_self_update_only_newer_and_can_be_disabled(installed, monkeypatch):
    target, cfg, restarts = installed
    data = new_agent(agent.AGENT_VERSION)
    server = UpdateServer(data)
    assert agent.self_update(server, cfg, release_for(data, agent.AGENT_VERSION), [], path=str(target)) is False
    assert agent.self_update(server, cfg, None, [], path=str(target)) is False
    cfg["auto_update"] = "false"
    newer = new_agent()
    assert agent.self_update(server, cfg, release_for(newer), [], path=str(target)) is False
    assert server.downloads == 0 and restarts == []
    assert agent.version_tuple("0.10.0") > agent.version_tuple("0.9.3") > agent.version_tuple("0.9")


def test_poll_triggers_self_update(agent_conf, monkeypatch):
    conf, collected = agent_conf
    server = FakeServer(False)
    updates = []
    monkeypatch.setattr(agent, "Client", server)
    monkeypatch.setattr(agent, "self_update", lambda client, cfg, release, argv, path=None: updates.append((release, argv)))
    server.release = {"version": "9.9.0", "sha256": "x"}
    orig_get = server.get

    def get(path, headers, attempts=1):
        status, body = orig_get(path, headers, attempts)
        if path == "/api/v1/agent/poll":
            body = {**body, "agent": server.release}
        return status, body
    server.get = get
    assert agent.main(["-c", conf, "--poll"]) == 0
    assert updates == [({"version": "9.9.0", "sha256": "x"}, ["-c", conf, "--poll"])] and collected == []


# --------------------------------------------------------------------------- container runtimes in use

@pytest.fixture
def runtimes_env(tmp_path, monkeypatch):
    """docker and podman installed, agent runs as root; all paths below tmp_path."""
    import collections

    Pw = collections.namedtuple("Pw", "pw_name pw_dir")
    users = {1000: Pw("anna", str(tmp_path / "home/anna")), 1764600004: Pw("markus", str(tmp_path / "home/markus"))}
    for uid in users:
        (tmp_path / "run/user" / str(uid)).mkdir(parents=True)
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.pwd, "getpwuid", lambda uid: users[uid])
    monkeypatch.setattr(agent, "run", lambda cmd, **kw: "Docker version 27.1.1" if cmd[:2] == ["docker", "--version"] else None)
    monkeypatch.setattr(agent, "DOCKER_SOCKET", str(tmp_path / "docker.sock"))
    monkeypatch.setattr(agent, "DOCKER_DATA", str(tmp_path / "docker/containers"))
    monkeypatch.setattr(agent, "PODMAN_STORAGE_CONF", str(tmp_path / "storage.conf"))
    monkeypatch.setattr(agent, "PODMAN_ROOT_STORAGE", str(tmp_path / "containers/storage"))
    monkeypatch.setattr(agent, "RUN_USER_DIRS", str(tmp_path / "run/user/*"))
    return tmp_path


def used_storage(path):
    write(path, "overlay-containers/containers.json", "[]")


def labels(runtimes):
    return sorted((r.name, r.user or "", r.error is not None) for r in runtimes)


def test_unused_runtimes_are_skipped(runtimes_env):
    # podman installed (Fedora: toolbox) but never used, docker CLI without daemon or containers
    assert agent.detect_runtimes(True) == []


def test_runtimes_in_use_are_scanned(runtimes_env):
    root = runtimes_env
    write(root, "docker.sock", "")
    used_storage(root / "containers/storage")
    used_storage(root / "home/anna/.local/share/containers/storage")  # markus never used podman
    assert labels(agent.detect_runtimes(True)) == [("docker", "", False), ("podman", "", False),
                                                   ("podman", "anna", False)]
    assert labels(agent.detect_runtimes(False)) == [("docker", "", False), ("podman", "", False)]


def test_custom_graphroot(runtimes_env):
    root = runtimes_env
    write(root, "storage.conf", '[storage]\ndriver = "overlay"\ngraphroot = "{}"\n'.format(root / "data/podman"))
    used_storage(root / "data/podman")
    assert labels(agent.detect_runtimes(False)) == [("podman", "", False)]


def test_docker_daemon_down_with_containers_reports_error(runtimes_env):
    root = runtimes_env
    (root / "docker/containers/abc123").mkdir(parents=True)
    errors = {}
    assert agent.collect_containers(False, errors) == []
    assert errors == {"containers:docker": "docker: docker daemon not running (1 containers on disk)"}


def test_runtime_errors_say_why(runtimes_env, monkeypatch):
    runtime = agent.Runtime("podman", ["podman"], rootless=False)
    monkeypatch.setattr(agent, "run_err", lambda cmd, timeout=60: (None, "exit 125: cannot find mappings for user markus"))
    with pytest.raises(RuntimeError, match="podman ps failed: exit 125: cannot find mappings"):
        agent._inspect(runtime)

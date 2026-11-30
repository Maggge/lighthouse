#!/usr/bin/env python3
"""Lighthouse scan agent.

Collects OS/kernel facts, installed packages, systemd units, cron jobs, settings,
network interfaces/addresses, listening ports and Docker/Podman containers and
sends them to the Lighthouse server.

Standard library only, compatible with Python 3.6+ (RHEL/Rocky 8 platform-python).

    lighthouse_agent.py --dry-run          # print the report as JSON
    lighthouse_agent.py                    # scan and send (uses /etc/lighthouse/agent.conf)
"""

import argparse
import configparser
import errno
import fcntl
import glob
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import pwd
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from datetime import datetime, timezone

AGENT_VERSION = "0.5.1"
DEFAULT_CONFIG = "/etc/lighthouse/agent.conf"

log = logging.getLogger("lighthouse-agent")

DEFAULTS = {
    "server_url": "",
    "enrollment_key": "",
    "verify_tls": "true",
    "ca_file": "",
    "token_file": "/var/lib/lighthouse/token",
    "timeout": "120",
    "scan_containers": "true",
    "scan_rootless_podman": "true",
    "check_updates": "true",
    "ignore_ephemeral_loopback_ports": "true",
    "poll": "true",
    "auto_update": "true",
}

UNIT_TYPES = ("service", "timer", "socket")


# =============================================================================== helpers


def run(cmd, timeout=60, env=None, ok_codes=(0,)):
    """Run a command and return stdout, or None if it is missing/failed."""
    if not shutil.which(cmd[0]):
        return None
    full_env = dict(os.environ, LC_ALL="C", LANG="C")
    if env:
        full_env.update(env)
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
            env=full_env, encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.debug("command %s failed: %s", cmd, exc)
        return None
    if proc.returncode not in ok_codes:
        log.debug("command %s exited %s: %s", cmd, proc.returncode, proc.stderr.strip()[:300])
        return None
    return proc.stdout


def run_rc(cmd, timeout=60):
    """Run a command and return (returncode, stdout); returncode None if missing."""
    if not shutil.which(cmd[0]):
        return None, ""
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
            env=dict(os.environ, LC_ALL="C", LANG="C"), encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return proc.returncode, proc.stdout


def run_err(cmd, timeout=60):
    """Run a command; returns (stdout, None) or (None, why it failed) for error messages."""
    if not shutil.which(cmd[0]):
        return None, "{} not found".format(cmd[0])
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
            env=dict(os.environ, LC_ALL="C", LANG="C"), encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired:
        return None, "timeout after {} s".format(timeout)
    except OSError as exc:
        return None, str(exc)
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout or "").strip().splitlines()
        return None, "exit {}{}".format(proc.returncode, ": " + lines[-1].strip()[:300] if lines else "")
    return proc.stdout, None


def read_file(path, default=None):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def rpath(root, path):
    """Path inside a (container) root filesystem."""
    if root in ("", "/"):
        return path
    return os.path.join(root, path.lstrip("/"))


def iso(ts):
    return datetime.fromtimestamp(int(ts), timezone.utc).isoformat()


def bool_str(value):
    return "true" if value else "false"


# =============================================================================== host facts


def parse_os_release(root="/"):
    text = read_file(rpath(root, "/etc/os-release")) or read_file(rpath(root, "/usr/lib/os-release")) or ""
    data = {}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        key, _, value = line.partition("=")
        data[key.strip()] = value.strip().strip('"').strip("'")
    return {
        "os_id": data.get("ID"),
        "os_version_id": data.get("VERSION_ID"),
        "os_name": data.get("NAME"),
        "os_pretty_name": data.get("PRETTY_NAME"),
        "os_codename": data.get("VERSION_CODENAME") or data.get("UBUNTU_CODENAME"),
    }


def machine_id():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        value = (read_file(path) or "").strip()
        if value:
            return value
    return None


def boot_time():
    for line in (read_file("/proc/stat") or "").splitlines():
        if line.startswith("btime "):
            return iso(line.split()[1])
    return None


def collect_host_facts():
    uname = os.uname()
    virt = (run(["systemd-detect-virt"], ok_codes=(0, 1)) or "").strip() or None
    facts = {
        "machine_id": machine_id(),
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "kernel_release": uname.release,
        "kernel_version": uname.version,
        "architecture": uname.machine,
        "virtualization": virt,
        "boot_time": boot_time(),
    }
    facts.update(parse_os_release("/"))
    return facts


# =============================================================================== packages


def _paragraphs(text):
    block = []
    for line in text.splitlines():
        if not line.strip():
            if block:
                yield block
            block = []
        else:
            block.append(line)
    if block:
        yield block


def packages_dpkg(root="/"):
    text = read_file(rpath(root, "/var/lib/dpkg/status"))
    if text is None:
        return None
    pkgs = []
    for block in _paragraphs(text):
        fields = {}
        for line in block:
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key] = value.strip()
        status = fields.get("Status", "").split()
        if len(status) < 3 or status[2] != "installed" or "Package" not in fields:
            continue
        version = fields.get("Version", "")
        source = fields.get("Source") or fields["Package"]
        m = re.match(r"^(\S+)(?:\s+\((.+)\))?$", source)
        source_name, source_version = (m.group(1), m.group(2) or version) if m else (source, version)
        pkgs.append({
            "manager": "dpkg", "name": fields["Package"], "version": version,
            "arch": fields.get("Architecture", ""), "source_name": source_name,
            "source_version": source_version, "origin": fields.get("Origin") or fields.get("Maintainer"),
        })
    return pkgs


def packages_apk(root="/"):
    text = read_file(rpath(root, "/lib/apk/db/installed"))
    if text is None:
        return None
    pkgs = []
    for block in _paragraphs(text):
        f = {}
        for line in block:
            if len(line) > 2 and line[1] == ":":
                f.setdefault(line[0], line[2:])
        if "P" in f and "V" in f:
            pkgs.append({
                "manager": "apk", "name": f["P"], "version": f["V"], "arch": f.get("A", ""),
                "source_name": f.get("o") or f["P"], "source_version": f["V"],
                "origin": f.get("m"), "installed_at": iso(f["t"]) if f.get("t", "").isdigit() else None,
            })
    return pkgs


def packages_pacman(root="/"):
    base = rpath(root, "/var/lib/pacman/local")
    if not os.path.isdir(base):
        return None
    pkgs = []
    for desc in glob.glob(os.path.join(base, "*", "desc")):
        f, key = {}, None
        for line in (read_file(desc) or "").splitlines():
            if line.startswith("%") and line.endswith("%"):
                key = line.strip("%")
            elif line and key and key not in f:
                f[key] = line
        if "NAME" in f:
            pkgs.append({
                "manager": "pacman", "name": f["NAME"], "version": f.get("VERSION", ""),
                "arch": f.get("ARCH", ""), "source_name": f.get("BASE") or f["NAME"],
                "source_version": f.get("VERSION"), "origin": f.get("PACKAGER"),
                "installed_at": iso(f["INSTALLDATE"]) if f.get("INSTALLDATE", "").isdigit() else None,
            })
    return pkgs


RPM_QF = "%{NAME}\\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\t%{VENDOR}\\t%{INSTALLTIME}\\n"


def has_rpmdb(root="/"):
    return any(os.path.isdir(rpath(root, p)) for p in ("/var/lib/rpm", "/usr/lib/sysimage/rpm")) and any(
        glob.glob(rpath(root, p)) for p in ("/var/lib/rpm/*", "/usr/lib/sysimage/rpm/*")
    )


def parse_rpm_output(text):
    pkgs = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 6 or parts[0] == "gpg-pubkey":
            continue
        name, version, arch, srpm, vendor, itime = parts[:6]
        source_name, source_version = name, version
        m = re.match(r"^(.+)-([^-]+)-([^-]+)\.(?:no)?src\.rpm$", srpm)
        if m:
            source_name, source_version = m.group(1), "{}-{}".format(m.group(2), m.group(3))
        pkgs.append({
            "manager": "rpm", "name": name, "version": version,
            "arch": "" if arch == "(none)" else arch, "source_name": source_name,
            "source_version": source_version, "origin": None if vendor == "(none)" else vendor,
            "installed_at": iso(itime) if itime.isdigit() else None,
        })
    return pkgs


def packages_rpm(root="/", exec_prefix=None):
    if not has_rpmdb(root):
        return None
    out = None
    if shutil.which("rpm"):
        cmd = ["rpm", "-qa", "--qf", RPM_QF]
        if root not in ("", "/"):
            cmd[1:1] = ["--root", root]
        out = run(cmd, timeout=180)
    if not out and exec_prefix:  # e.g. rpm DB format the host rpm cannot read
        out = run(exec_prefix + ["rpm", "-qa", "--qf", RPM_QF], timeout=180)
    if out is None:
        raise RuntimeError("rpm database found but could not be queried")
    return parse_rpm_output(out)


def collect_packages(root="/", exec_prefix=None):
    result, found = [], False
    for fn in (packages_dpkg, packages_apk, packages_pacman):
        pkgs = fn(root)
        if pkgs is not None:
            found = True
            result.extend(pkgs)
    pkgs = packages_rpm(root, exec_prefix)
    if pkgs is not None:
        found = True
        result.extend(pkgs)
    if not found:
        log.info("no package database found under %s", root)
    return result


# =============================================================================== systemd


def _systemctl_show(units, props):
    """Return {unit: {prop: value}} using batched `systemctl show`."""
    result = {}
    for i in range(0, len(units), 100):
        chunk = units[i:i + 100]
        out = run(["systemctl", "show", "--no-pager"] + ["-p" + p for p in props] + chunk, timeout=120)
        if out is None:
            continue
        for block in out.split("\n\n"):
            data = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            if data.get("Id"):
                result[data["Id"]] = data
    return result


class PackageOwner:
    """Maps binaries to the package that owns them (cached)."""

    def __init__(self):
        self.cache = {}
        if shutil.which("dpkg-query") and os.path.exists("/var/lib/dpkg/status"):
            self.kind = "dpkg"
        elif shutil.which("rpm") and has_rpmdb("/"):
            self.kind = "rpm"
        elif shutil.which("pacman"):
            self.kind = "pacman"
        else:
            self.kind = None

    def _query(self, path):
        if self.kind == "dpkg":
            out = run(["dpkg-query", "-S", path], ok_codes=(0,))
            if out:
                return out.split(":", 1)[0].split(",")[0].strip()
        elif self.kind == "rpm":
            out = run(["rpm", "-qf", "--qf", "%{NAME}\\n", path])
            if out and "not owned" not in out:
                return out.splitlines()[0].strip()
        elif self.kind == "pacman":
            out = run(["pacman", "-Qoq", path])
            if out:
                return out.splitlines()[0].strip()
        return None

    def owner(self, path):
        if not path or not self.kind:
            return None
        if path not in self.cache:
            candidates = [path]
            if path.startswith("/usr/"):  # usrmerge: /usr/bin/x may be registered as /bin/x
                candidates.append(path[4:])
            else:
                candidates.append("/usr" + path)
            self.cache[path] = None
            for cand in candidates:
                pkg = self._query(cand)
                if pkg:
                    self.cache[path] = pkg
                    break
        return self.cache[path]


def collect_services():
    if not shutil.which("systemctl") or not os.path.isdir("/run/systemd/system"):
        return None
    types = ",".join(UNIT_TYPES)
    units = {}

    out = run(["systemctl", "list-units", "--all", "--type=" + types, "--output=json", "--no-pager"])
    if out and out.strip().startswith("["):
        for u in json.loads(out):
            units[u["unit"]] = {"name": u["unit"], "load_state": u.get("load"), "active_state": u.get("active"),
                                "sub_state": u.get("sub"), "description": u.get("description")}
    else:
        out = run(["systemctl", "list-units", "--all", "--type=" + types, "--plain", "--no-legend", "--no-pager"])
        if out is None:
            raise RuntimeError("systemctl list-units failed")
        for line in out.splitlines():
            parts = line.replace("●", " ").split(None, 4)
            if len(parts) >= 4:
                units[parts[0]] = {"name": parts[0], "load_state": parts[1], "active_state": parts[2],
                                   "sub_state": parts[3], "description": parts[4] if len(parts) > 4 else None}

    out = run(["systemctl", "list-unit-files", "--type=" + types, "--plain", "--no-legend", "--no-pager"]) or ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, state = parts[0], parts[1]
        if re.search(r"@\.\w+$", name):  # template units
            continue
        units.setdefault(name, {"name": name})["unit_file_state"] = state

    services = sorted(n for n in units if n.endswith(".service") and units[n].get("load_state") == "loaded")
    details = _systemctl_show(services, ["Id", "ExecStart", "UnitFileState"])
    owners = PackageOwner()
    for name, unit in units.items():
        unit["unit_type"] = name.rsplit(".", 1)[-1]
        d = details.get(name)
        if d:
            m = re.search(r"path=([^ ;]+)", d.get("ExecStart", ""))
            if m:
                unit["exec_path"] = m.group(1)
                unit["package_name"] = owners.owner(m.group(1))
            if not unit.get("unit_file_state") and d.get("UnitFileState"):
                unit["unit_file_state"] = d["UnitFileState"]
    return list(units.values())


# =============================================================================== cron

CRON_SYS = re.compile(r"^(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(\S+)\s+(.+)$")
CRON_USER = re.compile(r"^(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$")
CRON_ENV = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")


def _cron_lines(text):
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and not CRON_ENV.match(line):
            yield line


def collect_cron(root="/"):
    jobs = []
    system_files = [rpath(root, "/etc/crontab")] + sorted(glob.glob(rpath(root, "/etc/cron.d/*")))
    for path in system_files:
        if not os.path.isfile(path) or path.endswith((".dpkg-dist", ".rpmnew", ".rpmsave", "~")):
            continue
        for line in _cron_lines(read_file(path)):
            m = CRON_SYS.match(line)
            if m:
                jobs.append({"source": path[len(root.rstrip("/")):] if root != "/" else path,
                             "schedule": " ".join(m.group(1).split()), "user": m.group(2),
                             "command": m.group(3)})

    for spool in ("/var/spool/cron/crontabs", "/var/spool/cron", "/etc/crontabs"):
        for path in sorted(glob.glob(rpath(root, spool + "/*"))):
            if not os.path.isfile(path):
                continue
            user = os.path.basename(path)
            for line in _cron_lines(read_file(path)):
                m = CRON_USER.match(line)
                if m:
                    jobs.append({"source": "crontab:" + user, "user": user,
                                 "schedule": " ".join(m.group(1).split()), "command": m.group(2)})

    for period in ("hourly", "daily", "weekly", "monthly"):
        for path in sorted(glob.glob(rpath(root, "/etc/cron.{}/*".format(period)))):
            name = os.path.basename(path)
            if name.startswith(".") or not os.path.isfile(path):
                continue
            try:
                executable = os.stat(path).st_mode & stat.S_IXUSR
            except OSError:
                continue
            if executable:
                src = "/etc/cron.{}/{}".format(period, name)
                jobs.append({"source": src, "user": "root", "schedule": "@" + period, "command": src})
    return jobs


# =============================================================================== settings


def _unit_enabled(*units):
    for unit in units:
        out = (run(["systemctl", "is-enabled", unit], ok_codes=(0, 1)) or "").strip()
        if out in ("enabled", "enabled-runtime", "static", "alias"):
            return True
    return False


def _update_settings(settings, os_id, check_updates):
    like = os_id or ""
    if os.path.exists("/usr/bin/apt-get"):
        dump = run(["apt-config", "dump"]) or ""
        periodic = re.search(r'APT::Periodic::Unattended-Upgrade "(\d+)"', dump)
        uu_installed = os.path.exists("/usr/bin/unattended-upgrade")
        settings["updates.mechanism"] = "unattended-upgrades" if uu_installed else "none"
        settings["updates.auto_enabled"] = bool_str(uu_installed and periodic is not None and periodic.group(1) != "0")
        if check_updates:
            out = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=180)
            if out is not None:
                inst = [line for line in out.splitlines() if line.startswith("Inst ")]
                settings["updates.pending_count"] = str(len(inst))
                settings["updates.security_pending_count"] = str(sum(1 for line in inst if "-security" in line))
    elif shutil.which("dnf") or shutil.which("yum"):
        timers = ("dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer")
        if any(_unit_enabled(t) for t in timers):
            conf = read_file("/etc/dnf/automatic.conf") or ""
            apply = re.search(r"^\s*apply_updates\s*=\s*(\S+)", conf, re.M)
            settings["updates.mechanism"] = "dnf-automatic"
            settings["updates.auto_enabled"] = bool_str(
                _unit_enabled("dnf-automatic-install.timer")
                or (apply is not None and apply.group(1).lower() in ("yes", "true", "1")))
        elif _unit_enabled("yum-cron.service"):
            settings["updates.mechanism"] = "yum-cron"
            settings["updates.auto_enabled"] = "true"
        else:
            settings["updates.mechanism"] = "none"
            settings["updates.auto_enabled"] = "false"
        tool = "dnf" if shutil.which("dnf") else "yum"
        if check_updates:
            rc, out = run_rc([tool, "-C", "-q", "check-update"], timeout=300)
            if rc in (0, 100):
                lines = [line for line in out.splitlines()
                         if len(line.split()) == 3 and "." in line.split()[0] and not line.startswith(" ")]
                settings["updates.pending_count"] = str(len(lines))
                sec = run([tool, "-C", "-q", "updateinfo", "list", "--security"], timeout=300)
                if sec is not None:
                    pkgs = {line.split()[-1] for line in sec.splitlines() if len(line.split()) >= 3}
                    settings["updates.security_pending_count"] = str(len(pkgs))
    elif shutil.which("pacman") or "arch" in like:
        settings["updates.mechanism"] = "none"
        settings["updates.auto_enabled"] = "false"
    elif shutil.which("apk"):
        settings["updates.mechanism"] = "none"
        settings["updates.auto_enabled"] = "false"
        if check_updates:
            out = run(["apk", "version", "-l", "<"], timeout=120)
            if out is not None:
                settings["updates.pending_count"] = str(max(0, len(out.splitlines()) - 1))


def _reboot_required(kernel_release):
    if os.path.exists("/var/run/reboot-required"):
        return True
    for cmd in (["needs-restarting", "-r"], ["dnf", "needs-restarting", "-r"]):
        rc, _ = run_rc(cmd, timeout=120)
        if rc in (0, 1):
            return rc == 1
    # Running kernel's modules removed by an upgrade (Arch, Alpine, ...)
    if os.path.isdir("/lib/modules") and not os.path.isdir("/lib/modules/" + kernel_release):
        return True
    return False


def collect_settings(facts, check_updates=True):
    settings = {}
    _update_settings(settings, facts.get("os_id"), check_updates)
    settings["system.reboot_required"] = bool_str(_reboot_required(facts.get("kernel_release") or ""))

    # Security
    enforce = run(["getenforce"])
    if enforce:
        settings["security.selinux"] = enforce.strip().lower()
    aa = read_file("/sys/module/apparmor/parameters/enabled")
    if aa is not None:
        settings["security.apparmor"] = bool_str(aa.strip() == "Y")
    firewall = "none"
    if (run(["systemctl", "is-active", "firewalld"], ok_codes=(0, 3)) or "").strip() == "active":
        firewall = "firewalld"
    elif re.search(r"^ENABLED=yes", read_file("/etc/ufw/ufw.conf") or "", re.M):
        firewall = "ufw"
    elif (run(["systemctl", "is-active", "nftables"], ok_codes=(0, 3)) or "").strip() == "active":
        firewall = "nftables"
    settings["security.firewall"] = firewall

    # SSH (sshd -T needs root)
    sshd = run(["sshd", "-T"]) or run(["/usr/sbin/sshd", "-T"])
    if sshd:
        conf = {}
        for line in sshd.splitlines():
            k, _, v = line.partition(" ")
            conf.setdefault(k.lower(), v.strip())
        for key, name in (("port", "ssh.port"), ("permitrootlogin", "ssh.permit_root_login"),
                          ("passwordauthentication", "ssh.password_auth"),
                          ("pubkeyauthentication", "ssh.pubkey_auth")):
            if key in conf:
                settings[name] = conf[key]

    # Time
    td = run(["timedatectl", "show"])
    if td:
        kv = dict(line.split("=", 1) for line in td.splitlines() if "=" in line)
        if "NTPSynchronized" in kv:
            settings["time.ntp_synced"] = bool_str(kv["NTPSynchronized"] == "yes")
        if kv.get("Timezone"):
            settings["time.timezone"] = kv["Timezone"]

    # Network
    out = run(["ip", "-j", "route", "show", "default"])
    if out:
        gws = sorted({r.get("gateway") for r in json.loads(out) if r.get("gateway")})
        if gws:
            settings["network.default_gateway"] = ",".join(gws)
    dns = [line.split()[1] for line in (read_file("/etc/resolv.conf") or "").splitlines()
           if line.startswith("nameserver") and len(line.split()) > 1]
    if dns:
        settings["network.dns_servers"] = ",".join(dns)

    # Hardware
    for f in ("sys_vendor", "product_name", "product_serial", "bios_version"):
        value = (read_file("/sys/class/dmi/id/" + f) or "").strip()
        if value:
            settings["hw." + f.replace("sys_", "")] = value
    cpu = re.search(r"^model name\s*:\s*(.+)$", read_file("/proc/cpuinfo") or "", re.M)
    if cpu:
        settings["hw.cpu_model"] = cpu.group(1).strip()
    settings["hw.cpu_count"] = str(os.cpu_count())
    mem = re.search(r"^MemTotal:\s*(\d+)", read_file("/proc/meminfo") or "", re.M)
    if mem:
        settings["hw.memory_mb"] = str(int(mem.group(1)) // 1024)
    return settings


# =============================================================================== network


def _iface_kind(name, link_type):
    if link_type == "loopback":
        return "loopback"
    base = "/sys/class/net/" + name
    if os.path.isdir(base + "/bridge"):
        return "bridge"
    if os.path.exists(base + "/bonding"):
        return "bond"
    if os.path.exists(base + "/device"):
        return "physical"
    return "virtual"


def collect_interfaces():
    out = run(["ip", "-j", "addr", "show"])
    if out is None:
        raise RuntimeError("`ip -j addr` not available")
    interfaces = []
    for i in json.loads(out):
        name = i.get("ifname")
        if not name or name.startswith("veth"):  # container veth pairs churn constantly
            continue
        addrs = [{"address": a["local"], "prefix_len": a.get("prefixlen", 0), "scope": a.get("scope")}
                 for a in i.get("addr_info", []) if a.get("local") and a.get("family") in ("inet", "inet6")]
        interfaces.append({
            "name": name, "mac": i.get("address") if i.get("link_type") != "loopback" else None,
            "state": (i.get("operstate") or "").lower() or None, "mtu": i.get("mtu"),
            "kind": _iface_kind(name, i.get("link_type")), "addresses": addrs,
        })
    return interfaces


def _pid_unit(pid):
    text = read_file("/proc/{}/cgroup".format(pid)) or ""
    units = re.findall(r"/([^/\s]+\.service)", text)
    return units[-1] if units else None


def _split_addr(local):
    host, _, port = local.rpartition(":")
    host = host.strip("[]").split("%", 1)[0]
    return host, port


def ephemeral_port_range():
    """Port range the kernel hands out for outgoing/auto-bound sockets."""
    try:
        low, high = (int(x) for x in read_file("/proc/sys/net/ipv4/ip_local_port_range", "").split())
        return low, high
    except ValueError:
        return 32768, 60999


def _is_ephemeral_loopback(bind_address, port, port_range):
    """IDEs, language servers, browsers etc. listen on 127.0.0.1 with a random port that
    changes on every start. Reporting them would fill the history with added/removed noise."""
    if not port_range[0] <= port <= port_range[1]:
        return False
    try:
        return ipaddress.ip_address(bind_address).is_loopback
    except ValueError:
        return False


def collect_ports(ignore_ephemeral_loopback=True):
    port_range = ephemeral_port_range() if ignore_ephemeral_loopback else None
    out = run(["ss", "-H", "-tulpn"]) or run(["ss", "-tulpn"])
    if out is None:
        raise RuntimeError("ss not available")
    ports = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] == "Netid":
            continue
        proto = parts[0]
        if proto not in ("tcp", "udp"):
            continue
        host, port = _split_addr(parts[4])
        if not port.isdigit():
            continue
        if port_range and _is_ephemeral_loopback(host, int(port), port_range):
            continue
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
        pname = re.search(r'\(\("([^"]+)"', proc_info)
        pid = re.search(r"pid=(\d+)", proc_info)
        ports.append({
            "protocol": proto, "bind_address": host, "port": int(port),
            "process_name": pname.group(1) if pname else None,
            "service_name": _pid_unit(pid.group(1)) if pid else None,
        })
    return ports


# =============================================================================== containers


class Runtime:
    def __init__(self, name, prefix, rootless, user=None, error=None):
        self.name = name  # docker | podman
        self.prefix = prefix  # command prefix, e.g. ["runuser", "-u", "bob", "--", "env", ..., "podman"]
        self.rootless = rootless
        self.user = user
        self.error = error  # set: cannot be queried, but has containers (server keeps them)

    def cmd(self, *args):
        return self.prefix + list(args)


DOCKER_SOCKET = "/var/run/docker.sock"
DOCKER_DATA = "/var/lib/docker/containers"
PODMAN_STORAGE_CONF = "/etc/containers/storage.conf"
PODMAN_ROOT_STORAGE = "/var/lib/containers/storage"
RUN_USER_DIRS = "/run/user/*"


def docker_runtime():
    """Docker if its daemon can be reached. A CLI without daemon is ignored, unless containers
    exist on disk: then an error, so the server does not mark them as removed."""
    if not shutil.which("docker"):
        return None
    version = run(["docker", "--version"]) or ""
    if "podman" in version.lower():  # podman-docker shim -> handled as podman
        return None
    if os.environ.get("DOCKER_HOST") or os.path.exists(DOCKER_SOCKET):
        return Runtime("docker", ["docker"], rootless=False)
    try:
        on_disk = len(os.listdir(DOCKER_DATA))
    except OSError:
        on_disk = 0
    if on_disk:
        return Runtime("docker", ["docker"], rootless=False,
                       error="docker daemon not running ({} containers on disk)".format(on_disk))
    return None


def has_podman_storage(graphroot):
    """True if podman was used with this storage (it keeps a containers.json per driver).
    Querying an unused podman would create the storage, or fail (no subuid mapping …)."""
    try:
        return bool(glob.glob(os.path.join(graphroot, "*-containers", "containers.json")))
    except OSError:
        return False


def podman_graphroot(conf, default):
    m = re.search(r'^\s*graphroot\s*=\s*["\']([^"\']+)["\']', read_file(conf) or "", re.M)
    return m.group(1) if m else default


def user_podman_storage(home):
    return podman_graphroot(os.path.join(home, ".config/containers/storage.conf"),
                            os.path.join(home, ".local/share/containers/storage"))


def detect_runtimes(scan_rootless):
    runtimes = []
    is_root = os.geteuid() == 0
    docker = docker_runtime()
    if docker:
        runtimes.append(docker)
    if not shutil.which("podman"):
        return runtimes
    if is_root:
        if has_podman_storage(podman_graphroot(PODMAN_STORAGE_CONF, PODMAN_ROOT_STORAGE)):
            runtimes.append(Runtime("podman", ["podman"], rootless=False))
    else:
        me = pwd.getpwuid(os.geteuid())
        if has_podman_storage(user_podman_storage(me.pw_dir)):
            runtimes.append(Runtime("podman", ["podman"], rootless=True, user=me.pw_name))
    if is_root and scan_rootless and shutil.which("runuser"):
        # rootless podman of logged-in users, only of those who actually use podman
        for path in sorted(glob.glob(RUN_USER_DIRS)):
            uid = os.path.basename(path)
            if not uid.isdigit() or int(uid) < 1000:
                continue
            try:
                entry = pwd.getpwuid(int(uid))
            except KeyError:
                continue
            if not has_podman_storage(user_podman_storage(entry.pw_dir)):
                continue
            prefix = ["runuser", "-u", entry.pw_name, "--", "env", "XDG_RUNTIME_DIR=" + path, "podman"]
            runtimes.append(Runtime("podman", prefix, rootless=True, user=entry.pw_name))
    return runtimes


def _inspect(runtime):
    if runtime.error:
        raise RuntimeError(runtime.error)
    ids, error = run_err(runtime.cmd("ps", "-a", "-q", "--no-trunc"), timeout=60)
    if ids is None:
        raise RuntimeError("{} ps failed: {}".format(runtime.name, error))
    ids = ids.split()
    if not ids:
        return []
    out, error = run_err(runtime.cmd("inspect", *ids), timeout=120)
    if out is None:
        raise RuntimeError("{} inspect failed: {}".format(runtime.name, error))
    return json.loads(out)


def _container_inventory(data, runtime):
    name = (data.get("Name") or "").lstrip("/")
    state = data.get("State") or {}
    config = data.get("Config") or {}
    pid = state.get("Pid") or 0
    running = bool(state.get("Running")) and pid > 0
    report = {
        "runtime": runtime.name,
        "name": name if not runtime.user or not runtime.rootless else "{}@{}".format(name, runtime.user),
        "container_id": data.get("Id"),
        "image": data.get("ImageName") or config.get("Image"),
        "image_id": data.get("Image"),
        "state": state.get("Status"),
        "rootless": runtime.rootless,
        "host": {"hostname": config.get("Hostname")},
        "errors": {},
    }

    # Network + ports (from inspect, also for stopped containers)
    net = data.get("NetworkSettings") or {}
    interfaces = []
    for net_name, n in sorted((net.get("Networks") or {}).items()):
        addrs = []
        if n.get("IPAddress"):
            addrs.append({"address": n["IPAddress"], "prefix_len": n.get("IPPrefixLen") or 32, "scope": "global"})
        if n.get("GlobalIPv6Address"):
            addrs.append({"address": n["GlobalIPv6Address"], "prefix_len": n.get("GlobalIPv6PrefixLen") or 128,
                          "scope": "global"})
        interfaces.append({"name": net_name[:64], "mac": n.get("MacAddress") or None,
                           "kind": "container-network", "addresses": addrs})
    if running:  # IPs of stopped containers are empty -> keep the last known ones
        report["interfaces"] = interfaces
    ports = []
    for spec, bindings in sorted((net.get("Ports") or {}).items()):
        port, _, proto = spec.partition("/")
        if not port.isdigit():
            continue
        for b in bindings or [None]:
            ports.append({
                "protocol": proto or "tcp", "port": int(port), "bind_address": "",
                "published_address": (b or {}).get("HostIp") or ("0.0.0.0" if b else None),
                "published_port": int(b["HostPort"]) if b and str(b.get("HostPort", "")).isdigit() else None,
            })
    # unique key on the server is (protocol, bind_address, port): keep one entry per container port
    dedup = {}
    for p in ports:
        dedup.setdefault((p["protocol"], p["port"]), p)
    report["ports"] = list(dedup.values())

    if not running:
        return report  # packages/cron/OS of stopped containers stay as last seen

    root = "/proc/{}/root".format(pid)
    if not os.path.isdir(root + "/etc") and not os.access(root, os.R_OK):
        report["errors"]["packages"] = "container rootfs not readable"
        return report
    report["host"].update(parse_os_release(root))
    exec_prefix = runtime.cmd("exec", data.get("Id"))
    try:
        report["packages"] = collect_packages(root, exec_prefix)
    except Exception as exc:  # noqa: BLE001
        report["errors"]["packages"] = str(exc)
    try:
        report["cronjobs"] = collect_cron(root)
    except Exception as exc:  # noqa: BLE001
        report["errors"]["cronjobs"] = str(exc)
    return report


def collect_containers(scan_rootless, errors):
    """Errors are reported per runtime ("containers:podman") so the server keeps the
    containers of a failed runtime instead of marking them as removed."""
    containers = []
    for runtime in detect_runtimes(scan_rootless):
        label = runtime.name + ("@" + runtime.user if runtime.user else "")
        try:
            inspected = _inspect(runtime)
        except Exception as exc:  # noqa: BLE001
            log.warning("container runtime %s failed: %s", label, exc)
            errors["containers:" + runtime.name] = "{}: {}".format(label, exc)[:500]
            continue
        for data in inspected:
            try:
                containers.append(_container_inventory(data, runtime))
            except Exception as exc:  # noqa: BLE001
                errors["containers:" + runtime.name] = "{}: {}".format(label, exc)[:500]
    return containers


# =============================================================================== report


def build_report(cfg, scan_containers=True):
    start = time.time()
    errors = {}

    def section(name, fn, *args):
        try:
            return fn(*args)
        except Exception as exc:  # noqa: BLE001
            log.warning("collector %s failed: %s", name, exc)
            errors[name] = str(exc)[:500]
            return None

    facts = collect_host_facts()
    # Settings first: tools like timedatectl start bus-activated units (systemd-timedated);
    # collecting services afterwards gives the same unit state on every scan.
    settings = section("settings", collect_settings, facts, cfg.getboolean("check_updates"))
    report = {
        "agent_version": AGENT_VERSION,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": facts,
        "packages": section("packages", collect_packages),
        "services": section("services", collect_services),
        "cronjobs": section("cronjobs", collect_cron),
        "settings": settings,
        "interfaces": section("interfaces", collect_interfaces),
        "ports": section("ports", collect_ports, cfg.getboolean("ignore_ephemeral_loopback_ports")),
    }
    if scan_containers:
        report["containers"] = collect_containers(cfg.getboolean("scan_rootless_podman"), errors)
    report["errors"] = errors
    report["duration_ms"] = int((time.time() - start) * 1000)
    return report


# =============================================================================== network scan
#
# Optional (switched on per host in the Lighthouse web interface): finds devices in the
# host's own networks and their open TCP ports, so that machines without an agent show up.

SCAN_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554, 587, 631,
    636, 873, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 3000, 3128, 3306, 3389, 5000, 5001,
    5060, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8006, 8008, 8080, 8081, 8086, 8088,
    8123, 8443, 8883, 8888, 9000, 9090, 9091, 9100, 9200, 9443, 10000, 10250, 11211, 15672, 27017, 32400,
)
# a refused connection also proves that a host is there
DISCOVERY_PORTS = (22, 80, 443, 445, 139, 3389, 8080, 9100, 53, 5000, 8443, 62078)
MAX_SCAN_ADDRESSES = 4096  # all subnets together
MIN_PREFIX = 22  # /22 = 1024 addresses; larger networks must be configured explicitly in smaller parts
# container, VM and VPN interfaces are not scanned automatically
SKIP_SCAN_IFACE = re.compile(r"^(lo|docker\d*|br-[0-9a-f]{12}|podman\d*|cni.*|virbr\d*|lxcbr\d*|lxdbr\d*|"
                             r"veth.*|flannel.*|cali.*|vxlan.*|tun\d*|tap\d*|wg\d*|tailscale\d*|zt.*)$")


def scan_targets(interfaces, wanted, own_addresses):
    """Subnets to scan: ``wanted`` CIDRs, or (empty) the IPv4 networks of the host's interfaces.
    Returns (targets [(network, interface)], skipped [{"cidr", "reason"}])."""
    targets, skipped = [], []
    if wanted:
        for cidr in wanted:
            try:
                targets.append((ipaddress.ip_network(cidr, strict=False), None))
            except ValueError:
                skipped.append({"cidr": cidr, "reason": "ungültiges Netz"})
    else:
        for iface in interfaces or []:
            if SKIP_SCAN_IFACE.match(iface.get("name") or ""):
                continue
            for a in iface.get("addresses") or []:
                if a.get("scope") not in (None, "global") or ":" in a["address"]:
                    continue
                net = ipaddress.ip_interface("{}/{}".format(a["address"], a["prefix_len"])).network
                targets.append((net, iface["name"]))
    result, seen, total = [], set(), 0
    for net, iface in targets:
        if net.version != 4 or net in seen:
            continue
        seen.add(net)
        if net.prefixlen < MIN_PREFIX:
            skipped.append({"cidr": str(net), "reason": "zu groß (mehr als /{}), bitte kleinere Netze angeben".format(MIN_PREFIX)})
            continue
        size = max(1, net.num_addresses - 2) if net.prefixlen < 31 else net.num_addresses
        if total + size > MAX_SCAN_ADDRESSES:
            skipped.append({"cidr": str(net), "reason": "Grenze von {} Adressen erreicht".format(MAX_SCAN_ADDRESSES)})
            continue
        total += size
        result.append((net, iface))
    return result, skipped


def _checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!{}H".format(len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp_sweep(addresses, timeout=1.5):
    """Ping all addresses at once over a raw socket (needs root). None if not permitted."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except (OSError, PermissionError):
        return None
    ident = os.getpid() & 0xFFFF
    wanted = set(addresses)
    alive = set()
    try:
        for seq, addr in enumerate(addresses):
            header = struct.pack("!BBHHH", 8, 0, 0, ident, seq & 0xFFFF)
            payload = b"lighthouse"
            packet = struct.pack("!BBHHH", 8, 0, _checksum(header + payload), ident, seq & 0xFFFF) + payload
            try:
                sock.sendto(packet, (addr, 0))
            except OSError:
                pass
            if seq % 64 == 63:
                time.sleep(0.01)  # don't flood the network
        deadline = time.time() + timeout
        while time.time() < deadline:
            sock.settimeout(max(0.05, deadline - time.time()))
            try:
                data, (src, _port) = sock.recvfrom(2048)
            except socket.timeout:
                break
            ihl = (data[0] & 0x0F) * 4
            if len(data) >= ihl + 8 and data[ihl] == 0 and src in wanted:
                if struct.unpack("!H", data[ihl + 4:ihl + 6])[0] == ident:
                    alive.add(src)
    finally:
        sock.close()
    return alive


def tcp_probe(address, port, timeout=0.6):
    """'open', 'closed' (connection refused: the host exists) or None (no answer)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        rc = sock.connect_ex((address, port))
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()
    if rc == 0:
        return "open"
    if rc == errno.ECONNREFUSED:
        return "closed"
    return None


def arp_table():
    """IPv4 -> MAC of complete neighbour entries (devices that answered ARP in the local network)."""
    result = {}
    for line in (read_file("/proc/net/arp") or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "0x2" and parts[3] != "00:00:00:00:00:00":
            result[parts[0]] = parts[3].lower()
    return result


def _reverse_dns(addresses, budget=10.0):
    names = {}
    if not addresses:
        return names
    pool = ThreadPoolExecutor(max_workers=32)
    futures = {pool.submit(socket.gethostbyaddr, a): a for a in addresses}
    try:
        for fut in as_completed(futures, timeout=budget):
            try:
                names[futures[fut]] = fut.result()[0]
            except (OSError, socket.herror):
                pass
    except FuturesTimeout:
        log.info("reverse DNS: stopped after %.0f s", budget)
    pool.shutdown(wait=False)
    return names


def network_scan(interfaces, own_addresses, wanted_subnets=None, ports=None, threads=128, budget=600):
    """Discover devices and their open TCP ports in the given (or the host's own) networks."""
    started = time.time()
    ports = sorted(set(int(p) for p in (ports or SCAN_PORTS) if 0 < int(p) < 65536))
    targets, skipped = scan_targets(interfaces, wanted_subnets, own_addresses)
    own = set(own_addresses)
    for net, _iface in targets:  # also works without `ip` (minimal systems)
        local = local_address_for(net)
        if local:
            own.add(local)
    addresses = []
    for net, _iface in targets:
        hosts = list(net.hosts()) if net.prefixlen < 31 else list(net)
        addresses += [str(a) for a in hosts if str(a) not in own]
    found = {}  # address -> {"found_by": set(), "ports": set()}

    def mark(addr, how):
        found.setdefault(addr, {"found_by": set(), "ports": set()})["found_by"].add(how)

    # 1. discovery: ICMP (root), TCP probes, then the ARP cache the probes filled
    for addr in icmp_sweep(addresses) or ():
        mark(addr, "icmp")
    pool = ThreadPoolExecutor(max_workers=threads)
    try:
        probes = {pool.submit(tcp_probe, a, p): (a, p) for a in addresses if a not in found for p in DISCOVERY_PORTS}
        for fut in as_completed(probes):
            state = fut.result()
            addr, port = probes[fut]
            if state:
                mark(addr, "tcp")
                if state == "open":
                    found[addr]["ports"].add(port)
        arp = arp_table()
        for addr in addresses:
            if addr in arp:
                mark(addr, "arp")

        # 2. port scan of the devices found
        todo = [(a, p) for a in found for p in ports if p not in found[a]["ports"]]
        scans = {pool.submit(tcp_probe, a, p): (a, p) for a, p in todo}
        for fut in as_completed(scans):
            if fut.result() == "open":
                addr, port = scans[fut]
                found[addr]["ports"].add(port)
            if time.time() - started > budget:
                log.warning("network scan: time budget of %d s exceeded, stopping", budget)
                break
    finally:
        pool.shutdown(wait=False)

    names = _reverse_dns(list(found))
    hosts = []
    for addr in sorted(found, key=lambda a: ipaddress.ip_address(a)):
        info = found[addr]
        hosts.append({
            "address": addr, "mac": arp.get(addr), "hostname": names.get(addr),
            "ports": sorted(info["ports"]), "found_by": sorted(info["found_by"]),
        })
    return {
        "started_at": datetime.fromtimestamp(started, timezone.utc).isoformat(),
        "duration_ms": int((time.time() - started) * 1000),
        "subnets": [{"cidr": str(net), "interface": iface} for net, iface in targets],
        "skipped": skipped,
        "ports_scanned": len(ports),
        "addresses_scanned": len(addresses),
        "hosts": hosts,
    }


def local_address_for(network):
    """The host's own source address towards ``network`` (UDP connect sends nothing)."""
    target = next(iter(network.hosts()), network.network_address) if network.prefixlen < 31 else network.network_address
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((str(target), 9))
        address = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    return address if ipaddress.ip_address(address) in network else None


def own_ipv4_addresses(interfaces):
    return [a["address"] for i in interfaces or [] for a in i.get("addresses") or [] if ":" not in a["address"]]


# =============================================================================== transport


class Client:
    def __init__(self, cfg):
        self.base = cfg["server_url"].rstrip("/")
        self.timeout = cfg.getint("timeout")
        if cfg.getboolean("verify_tls"):
            self.ctx = ssl.create_default_context(cafile=cfg["ca_file"] or None)
        else:
            self.ctx = ssl._create_unverified_context()  # noqa: S323

    def post(self, path, payload, headers):
        body = gzip.compress(json.dumps(payload).encode("utf-8"))
        hdrs = {"Content-Type": "application/json", "Content-Encoding": "gzip"}
        hdrs.update(headers)
        return self._request("POST", path, body, hdrs)

    def get(self, path, headers, attempts=1):
        return self._request("GET", path, None, dict(headers), attempts)

    def download(self, path, headers=None):
        """GET returning the raw bytes (agent update)."""
        return self._request("GET", path, None, dict(headers or {}), 2, raw=True)

    def _request(self, method, path, body, hdrs, attempts=3, raw=False):
        hdrs["User-Agent"] = "lighthouse-agent/" + AGENT_VERSION
        req = urllib.request.Request(self.base + path, data=body, headers=hdrs, method=method)
        last_exc = None
        for attempt in range(attempts):
            try:
                kwargs = {"timeout": self.timeout}
                if self.base.startswith("https"):
                    kwargs["context"] = self.ctx
                with urllib.request.urlopen(req, **kwargs) as resp:
                    data = resp.read()
                    return resp.status, data if raw else json.loads(data.decode("utf-8") or "null")
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")
                if exc.code < 500:
                    return exc.code, detail
                last_exc = "{} {}".format(exc.code, detail[:300])
            except (urllib.error.URLError, OSError) as exc:
                last_exc = str(exc)
            log.warning("request to %s failed (attempt %d): %s", path, attempt + 1, last_exc)
            if attempt + 1 < attempts:
                time.sleep(5 * (attempt + 1))
        raise RuntimeError("server not reachable: {}".format(last_exc))


def server_config(client, token, cache_path):
    """Settings the admin made in the web interface (network scan …); cached for offline runs."""
    try:
        status, body = client.get("/api/v1/agent/config", {"Authorization": "Bearer " + token})
        if status == 200 and isinstance(body, dict):
            try:
                fd = os.open(cache_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    json.dump(body, fh)
            except OSError:
                pass
            return body
        if status != 404:  # 404: older server without this endpoint
            log.warning("could not load the configuration from the server (%s)", status)
    except RuntimeError as exc:
        log.warning("%s; using the cached configuration", exc)
    try:
        return json.loads(read_file(cache_path) or "{}")
    except ValueError:
        return {}


def load_token(path):
    return (read_file(path) or "").strip() or None


def save_token(path, token):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token + "\n")


INSTALL_TOKEN_PREFIX = "lhe_"


def register(client, cfg, facts):
    if not cfg["enrollment_key"]:
        raise RuntimeError("no token and no enrollment_key configured")
    if not facts.get("machine_id"):
        raise RuntimeError("no /etc/machine-id - cannot register")
    status, body = client.post("/api/v1/agent/register",
                               {"machine_id": facts["machine_id"], "hostname": facts.get("hostname")},
                               {"X-Enrollment-Key": cfg["enrollment_key"]})
    if status == 409:
        raise RuntimeError("this host is already registered in Lighthouse, but its token is missing here. "
                           "Revoke the host's token in Lighthouse (host page > Token sperren), then run again.")
    if status == 401:
        raise RuntimeError("registration rejected: enrollment key / install token invalid or expired")
    if status != 201:
        raise RuntimeError("registration failed ({}): {}".format(status, body))
    save_token(cfg["token_file"], body["token"])
    log.info("registered as host id %s", body["host_id"])
    return body["token"]


# =============================================================================== main


def acquire_lock(path):
    """Only one run at a time (daily timer, poll, manual start). Returns the open lock file,
    or None if another run holds it."""
    try:
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        fh = open(path, "a")
    except OSError as exc:
        log.warning("cannot create lock file %s: %s", path, exc)
        return True  # don't prevent scanning because of the lock
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError) as exc:
        fh.close()
        if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            return None
        log.warning("cannot lock %s: %s", path, exc)
        return True
    return fh


def poll(client, token):
    """--poll: ask the server whether it wants a scan now (one small request). Returns its answer
    ({"scan": bool, "reason": ..., "agent": {...}}) or None."""
    try:
        status, body = client.get("/api/v1/agent/poll", {"Authorization": "Bearer " + token})
    except RuntimeError as exc:
        log.debug("poll failed: %s", exc)
        return None
    if status == 401:
        log.error("token rejected (revoked?)")
        return None
    if status != 200 or not isinstance(body, dict):
        log.debug("poll: HTTP %s", status)  # 404: older server
        return None
    if body.get("scan"):
        log.info("scan requested by the server%s", ": " + body["reason"] if body.get("reason") else "")
    return body


# =============================================================================== self update

UPDATE_RETRY_SECONDS = 6 * 3600


def version_tuple(version):
    parts = []
    for part in str(version or "").split("."):
        m = re.match(r"\d+", part)
        parts.append(int(m.group(0)) if m else 0)
    return tuple(parts)


def reexec(path, argv):
    """Start the new agent in place of this process (the lock file is closed on exec)."""
    logging.shutdown()
    os.execv(sys.executable, [sys.executable, path] + list(argv))


def self_update(client, cfg, release, argv, path=None):
    """Replace this file with the newer agent the server hands out, then re-run with the same
    arguments. Only newer versions; the download must match the announced checksum and version
    and compile with this Python. On any problem the current agent keeps running (and the
    same version is not tried again for some hours). Returns False if nothing was replaced."""
    if not release or not cfg.getboolean("auto_update"):
        return False
    version, digest = release.get("version"), release.get("sha256")
    if not version or not digest or version_tuple(version) <= version_tuple(AGENT_VERSION):
        return False
    path = path or os.path.realpath(__file__)
    state_dir = os.path.dirname(cfg["token_file"]) or "."
    marker = os.path.join(state_dir, "agent-update.failed")
    try:
        failed_version, failed_at = (read_file(marker) or "").split()
        if failed_version == version and time.time() - float(failed_at) < UPDATE_RETRY_SECONDS:
            return False
    except ValueError:
        pass
    if not os.access(os.path.dirname(path), os.W_OK):
        log.warning("agent %s available, but %s is not writable", version, os.path.dirname(path))
        return False

    def failed(reason):
        log.warning("agent update to %s failed: %s", version, reason)
        try:
            with open(marker, "w") as fh:
                fh.write("{} {}\n".format(version, int(time.time())))
        except OSError:
            pass
        return False

    log.info("updating the agent %s -> %s", AGENT_VERSION, version)
    try:
        status, data = client.download(release.get("url") or "/api/v1/agent/lighthouse_agent.py")
    except RuntimeError as exc:
        return failed(str(exc))
    if status != 200 or not isinstance(data, bytes):
        return failed("HTTP {}".format(status))
    if hashlib.sha256(data).hexdigest() != digest:
        return failed("checksum mismatch")
    text = data.decode("utf-8", "replace")
    if 'AGENT_VERSION = "{}"'.format(version) not in text:
        return failed("version mismatch in the downloaded file")
    try:
        compile(text, path, "exec")  # e.g. syntax this Python does not understand
    except (SyntaxError, ValueError) as exc:
        return failed("does not compile with Python {}: {}".format(sys.version.split()[0], exc))
    tmp = path + ".new"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o755)
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return failed(str(exc))
    try:
        os.unlink(marker)
    except OSError:
        pass
    log.info("agent updated to %s, restarting", version)
    reexec(path, argv)
    return True


def load_config(path, overrides):
    parser = configparser.ConfigParser(defaults=DEFAULTS)
    if path and os.path.exists(path):
        parser.read(path)
    if not parser.has_section("agent"):
        parser.add_section("agent")
    for key, value in overrides.items():
        if value is not None:
            parser.set("agent", key, str(value))
    return parser["agent"]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    ap = argparse.ArgumentParser(description="Lighthouse inventory agent")
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG)
    ap.add_argument("--server", help="override server_url")
    ap.add_argument("--token-file", help="override token_file")
    ap.add_argument("--dry-run", action="store_true", help="print the report instead of sending it")
    ap.add_argument("-o", "--output", help="also write the report to this file")
    ap.add_argument("--no-containers", action="store_true", help="skip Docker/Podman")
    ap.add_argument("--no-update-check", action="store_true", help="skip counting pending updates")
    ap.add_argument("--reregister", action="store_true", help="discard the stored token and register again")
    ap.add_argument("--network-scan", metavar="CIDRS",
                    help="scan networks now (comma separated, or 'auto' for the host's own networks), "
                         "regardless of the setting in Lighthouse; also works with --dry-run")
    ap.add_argument("--poll", action="store_true",
                    help="only scan if the server asks for it (run every few minutes by a timer)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s", stream=sys.stderr)
    cfg = load_config(args.config, {
        "server_url": args.server, "token_file": args.token_file,
        "check_updates": "false" if args.no_update_check else None,
    })
    scan_containers = cfg.getboolean("scan_containers") and not args.no_containers

    client = token = None
    lock = None
    if not args.dry_run:
        if not cfg["server_url"]:
            log.error("server_url not configured (%s or --server)", args.config)
            return 2
        lock = acquire_lock(os.path.join(os.path.dirname(cfg["token_file"]) or ".", "agent.lock"))
        if lock is None:
            log.info("another run of the agent is in progress, nothing to do")
            return 0
        client = Client(cfg)
        if args.poll:
            token = load_token(cfg["token_file"])
            if not cfg.getboolean("poll") or token is None:
                return 0  # not registered yet: the daily run registers
            answer = poll(client, token)
            if answer is None:
                return 0
            self_update(client, cfg, answer.get("agent"), argv)
            if not answer.get("scan"):
                return 0
        token = None if args.reregister else load_token(cfg["token_file"])
        if token is None:
            # register before the (slow) collection, so the host shows up in Lighthouse right away
            try:
                token = register(client, cfg, collect_host_facts())
            except RuntimeError as exc:
                log.error("%s", exc)
                return 3

    scan_cfg = {}
    if client is not None:
        cache = os.path.join(os.path.dirname(cfg["token_file"]) or ".", "server-config.json")
        server_cfg = server_config(client, token, cache)
        if not args.poll:  # (the poll answer was checked already)
            self_update(client, cfg, server_cfg.get("agent"), argv)
        scan_cfg = server_cfg.get("network_scan") or {}
    if args.network_scan:
        wanted = [] if args.network_scan == "auto" else [c.strip() for c in args.network_scan.split(",") if c.strip()]
        scan_cfg = {"enabled": True, "subnets": wanted, "ports": scan_cfg.get("ports") or []}

    report = build_report(cfg, scan_containers)
    if scan_cfg.get("enabled"):
        log.info("network scan: %s", ", ".join(scan_cfg.get("subnets") or []) or "own networks")
        try:
            report["network_scan"] = network_scan(
                report.get("interfaces") or [], own_ipv4_addresses(report.get("interfaces")),
                scan_cfg.get("subnets") or None, scan_cfg.get("ports") or None)
            ns = report["network_scan"]
            log.info("network scan: %d devices in %s (%d addresses, %d ports) in %d ms", len(ns["hosts"]),
                     ", ".join(s["cidr"] for s in ns["subnets"]) or "-", ns["addresses_scanned"],
                     ns["ports_scanned"], ns["duration_ms"])
            for skip in ns["skipped"]:
                log.warning("network scan: %s skipped: %s", skip["cidr"], skip["reason"])
        except Exception as exc:  # noqa: BLE001
            log.warning("network scan failed: %s", exc)
            report["errors"]["network_scan"] = str(exc)[:500]
    log.info("collected %d packages, %d services, %d containers in %d ms (errors: %s)",
             len(report["packages"] or []), len(report["services"] or []),
             len(report.get("containers") or []), report["duration_ms"], ", ".join(report["errors"]) or "none")

    if args.output:
        with open(args.output, "w") as fh:
            json.dump(report, fh, indent=2)
    if args.dry_run:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    headers = {"Authorization": "Bearer " + token}
    if cfg["enrollment_key"].startswith(INSTALL_TOKEN_PREFIX):
        # installer re-run on a registered host: lets the "Host hinzufügen" dialog show it
        headers["X-Enrollment-Key"] = cfg["enrollment_key"]
    status, body = client.post("/api/v1/agent/scan", report, headers)
    if status == 401:
        log.error("token rejected (revoked?). Run with --reregister after the admin allowed it.")
        return 3
    if status != 200:
        log.error("scan upload failed (%s): %s", status, body)
        return 1
    log.info("scan %s accepted, %d changes: %s", body["scan_id"], body["change_count"],
             json.dumps(body["changes"], sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

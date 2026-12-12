# Lighthouse

**[English](#english) · [Deutsch](#deutsch)**

<a id="english"></a>

Inventory for Linux servers and clients: operating system, kernel, installed packages, systemd units,
cron jobs, settings (automatic updates, SSH, SELinux …), IP addresses and subnets, open ports, and
Docker/Podman containers. Every change is recorded in a history. A CVE tracker matches the packages
against the security data of the distributions, and Lighthouse can trigger updates via webhooks and
verify them with a fresh scan.

- **Server:** FastAPI + SQLModel, SQLite (default) or MariaDB, migrations with Alembic
- **Agent:** a single Python script without dependencies (Python ≥ 3.6), runs daily as a systemd oneshot
- **Worker:** background process for CVE data, matching, update runs and mail; start as many as you like

The web interface is in German.

## Server

```bash
uv sync --all-extras                 # incl. pymysql for MariaDB
cp .env.example .env
uv run alembic upgrade head
uv run lighthouse-admin create-user <name>    # first admin, asks for the password
uv run uvicorn lighthouse.main:app --host 0.0.0.0 --port 8000
uv run lighthouse-worker                      # second terminal / own service, see Worker
```

Web interface: `http://localhost:8000/`, API docs: `http://localhost:8000/docs`

Configuration via environment variables or `.env` (all of them are listed in `.env.example`):

| Variable | Meaning |
|---|---|
| `LIGHTHOUSE_DATABASE_URL` | `sqlite:///./lighthouse.db` or `mysql+pymysql://user:pw@host/lighthouse?charset=utf8mb4` |
| `LIGHTHOUSE_ENROLLMENT_KEY` | Optional: shared key for registration by automation (Ansible …); empty = off |
| `LIGHTHOUSE_PUBLIC_URL` | Address agents use to reach the server (install command, links, callbacks); empty = taken from the request |
| `LIGHTHOUSE_ADMIN_TOKEN` | Optional: bearer token with admin rights for scripts/curl (empty = off) |
| `LIGHTHOUSE_SESSION_IDLE_MINUTES` / `_SESSION_MAX_HOURS` | Logout after inactivity (480 min) or at the latest after 168 h |
| `LIGHTHOUSE_COOKIE_SECURE` | `Secure` flag of the session cookie; default: only when accessed via https |
| `LIGHTHOUSE_LOCAL_LOGIN` | `false` allows only the Microsoft login |
| `LIGHTHOUSE_ENTRA_*` | Microsoft Entra login, see [Users and login](#users-and-login) |
| `LIGHTHOUSE_CVE_SYNC_HOURS` | Interval of the CVE data update in hours (6), `0` = manual only |
| `LIGHTHOUSE_CVE_INCLUDE_NEGLIGIBLE` | Also CVEs the distribution rates as irrelevant (Debian "unimportant"); off by default |
| `LIGHTHOUSE_NETWORK_STALE_DAYS` | Devices from the network scan not found for this many days are hidden (7) |
| `LIGHTHOUSE_OSV_URL`, `LIGHTHOUSE_CVE_TMP_DIR` | OSV mirror instead of osv-vulnerabilities.storage.googleapis.com; directory for downloads (Ubuntu ~1 GB) |
| `LIGHTHOUSE_AGENT_AUTO_UPDATE` | Agents update themselves to the version the server hands out (default on) |
| `LIGHTHOUSE_SECRET_KEY`, `LIGHTHOUSE_TIMEZONE`, `LIGHTHOUSE_SMTP_*` | See [Automatic updates](#automatic-updates) |

**MariaDB:** Create an empty database (`CREATE DATABASE lighthouse`), then run `alembic upgrade head`.
The tables are created with `utf8mb4_bin`, so unique keys are case-sensitive, as in SQLite.

**Changing the schema:** Adjust the model in `server/lighthouse/models/`, run
`uv run alembic revision --autogenerate -m "…"`, review the generated migration and run
`uv run alembic upgrade head`.

## Web interface

`http://localhost:8000/` (redirects to `/ui/`). Log in with username and password or via Microsoft,
see [Users and login](#users-and-login).

- **Node map:** Subnets, hosts and containers as a graph, plus unknown devices from the network scan
  as "?" with IP and open ports. A click on a node shows details, a double click opens the host page.
  - **Local networks:** Docker, Podman and libvirt networks (`docker0`, `br-…`, `podman…`, `virbr…`)
    have the same addresses on every host. They are therefore drawn per host as a local network
    (dashed), instead of connecting all Docker hosts with each other.
  - **Folded containers:** Containers and these local networks are folded into their host
    ("+2 Container") and fan out when the host is selected or the map search finds something inside.
  - **Zooming out:** Nodes shrink slower than the map, so they stay recognizable.
- **Search** (key `/`): hosts, containers, images, operating systems, packages, services, IP addresses
  and ports. `openssl <3.0.15` jumps straight to the package search with a version range.
- **Packages:** installations of a package across all systems with the version distribution.
- **Hosts:**
  - **List:** filters for type, OS and name/image. Containers are grouped under their host,
    collapsible per host.
  - **Detail page:** packages, services, ports, addresses, interfaces, cron jobs, settings, history
    and scans. Admins can revoke the agent token or delete the host there.
- **Add host** (hosts page, admins only): copy the install command, watch the registration live, see
  [Agent](#agent).
- **Vulnerabilities**, **Updates:** see [CVE tracker](#cve-tracker) and [Automatic updates](#automatic-updates).
- **Users** (admins only): create users, change roles, deactivate, reset passwords, log out everywhere.
  **My account** (click on the name): change your own password.

The interface has no build step: Vue 3 and Cytoscape.js live in `server/lighthouse/web/vendor/` and
are served by the server, so neither Node.js nor internet access is needed. The pages are in
`server/lighthouse/web/js/views/`.

## Users and login

Roles: **Admin** (everything, incl. user management, revoking tokens, deleting hosts, maintaining
subnets) and **Viewer** (read only).

**Local users** log in with a password (at least 10 characters, stored as a scrypt hash). Create the
first admin on the server, further users in the web interface under *Benutzer*:

```bash
uv run lighthouse-admin create-user alice                   # role admin, asks for the password
uv run lighthouse-admin create-user bob --role viewer
uv run lighthouse-admin set-password alice                  # forgotten password
uv run lighthouse-admin list-users
```

After 10 failed attempts for a username (or 50 from one IP) within 15 minutes, login is temporarily
blocked.

**Sessions:** After login the server sets an HttpOnly cookie. The database (`user_session`) only holds
its SHA-256 hash. When a user is deactivated, deleted or gets a new password, their sessions end
immediately. Behind a reverse proxy with TLS, start uvicorn with
`--proxy-headers --forwarded-allow-ips=<proxy-ip>` so the cookie gets the `Secure` flag (or set
`LIGHTHOUSE_COOKIE_SECURE=true`).

### Microsoft Entra ID (SSO)

1. Entra admin center → *App registrations* → *New registration*: name "Lighthouse", *Accounts in this
   organizational directory only*, redirect URI platform **Web**:
   `https://lighthouse.example.org/api/v1/auth/entra/callback`.
   For local testing `http://localhost:8000/api/v1/auth/entra/callback` works as well.
2. *Certificates & secrets* → *New client secret*. Enter the **value** as
   `LIGHTHOUSE_ENTRA_CLIENT_SECRET` and note the expiry date.
3. In `.env`:
   ```
   LIGHTHOUSE_PUBLIC_URL=https://lighthouse.example.org
   LIGHTHOUSE_ENTRA_TENANT_ID=<Directory (tenant) ID>
   LIGHTHOUSE_ENTRA_CLIENT_ID=<Application (client) ID>
   LIGHTHOUSE_ENTRA_CLIENT_SECRET=<secret value>
   ```
   The login page then shows *Mit Microsoft anmelden*.

`LIGHTHOUSE_ENTRA_ROLE_SOURCE` controls which Entra users get in and with which role:

- **`local`** (default): Roles are managed in Lighthouse.
  - An admin creates the user under *Benutzer → Microsoft Entra* with their sign-in name (UPN, e.g.
    `jane.doe@example.org`). On the first login the account is bound to the Entra object ID.
  - Unknown users are rejected. With `LIGHTHOUSE_ENTRA_DEFAULT_ROLE=viewer` they are created as viewers
    instead. In that case, enable *Assignment required* in Entra under *Enterprise applications →
    Lighthouse → Properties*, otherwise everyone in the tenant gets in.
- **`claims`**: Roles come from Entra.
  - Create the app roles `Lighthouse.Admin` and `Lighthouse.Viewer` in the app registration under
    *App roles* (allowed member types: users/groups) and assign them under *Enterprise applications →
    Lighthouse → Users and groups*.
  - The role is taken over at every login; users without a role are rejected.
  - The role names can be changed with `LIGHTHOUSE_ENTRA_ADMIN_ROLE` / `_VIEWER_ROLE`.

An Entra login never takes over a local password account with the same name.

Technical details: OpenID Connect (authorization code flow with PKCE and client secret). The ID token
is checked against the tenant's signing keys, as are issuer, audience, expiry and nonce.

## Network scan

Optionally the agent also finds devices **without** an agent: printers, switches, IoT devices,
forgotten servers. It is enabled per host in the web interface (host page → *Netzwerkscan*, admins
only). The agent fetches the setting from the server on every run, so it takes effect at the next
daily run or immediately with `systemctl start lighthouse-agent`.

**How it works:**
1. **Networks:** By default the host's own IPv4 networks. Docker, Podman, libvirt and VPN networks are
   never scanned automatically. Alternatively, enter your own networks.
2. **Limits:** at most /22 (1024 addresses) per network and 4096 addresses in total. Split larger
   networks into subnets.
3. **Finding devices:** ICMP ping (as root, via a raw socket), TCP connection attempts (a "connection
   refused" also reveals a device) and the kernel's ARP table, which also provides the MAC address.
4. **Checking ports:** Devices found are checked for about 70 common TCP ports (SSH, HTTP(S), SMB, RDP,
   databases, printers, MQTT, Kubernetes …), or for a list of your own. The DNS name comes from a
   reverse lookup.
5. **Duration:** A /24 typically takes 5–30 seconds.

**Results:**
- **Unknown:** a device whose IP belongs to no inventoried host or container. On the node map it hangs
  off its subnet as "?" with name, IP and open ports.
- **Detail panel:** shows MAC address, DNS name, timestamps and the host that found the device. Known
  devices can be named there (monitor icon instead of "?") or hidden.
- **Agent installed later:** When a device gets an agent later, the question mark disappears by itself.
- **Stale devices:** Devices not found for more than `LIGHTHOUSE_NETWORK_STALE_DAYS` (7) days are hidden.

Testing without a server, even without the scan enabled:
`python3 agent/lighthouse_agent.py --dry-run -c /dev/null --network-scan 192.168.1.0/24`
(or `--network-scan auto`).

Note: A port scan can trigger intrusion detection systems. Check with the people responsible for the
network first.

## Worker

Longer-running work is done by `lighthouse-worker`, not the web server: loading CVE data and matching
hosts, triggering and verifying updates, sending mail. The jobs live in a table of the existing
database, so no additional infrastructure is needed.

```bash
uv run lighthouse-worker                     # all job kinds, 2 threads
uv run lighthouse-worker -c 4 --kinds 'cve.*'
uv run lighthouse-admin jobs                 # queue, errors, active workers
```

- **Scaling:** Any number of workers, also on other machines with access to the database. Each job is
  assigned to exactly one worker. MariaDB gives real parallelism; with SQLite one worker is enough.
- **Reliability:**
  - A crashed worker's jobs go to the others after the lease expires (`--lease`, default 5 minutes).
  - Failed jobs are retried with increasing delays.
  - `SIGTERM` lets running jobs finish.
- **Schedules:** Recurring jobs (CVE update, cleanup) are created by exactly one of the workers.
- **Warning:** If no worker is running, the *Schwachstellen* page shows a notice.
- **As a service:** The template `deploy/lighthouse-worker@.service` starts several instances with
  `systemctl enable --now lighthouse-worker@1 lighthouse-worker@2`. Adjust path, user and working
  directory first.

## CVE tracker

Menu item *Schwachstellen*: which known vulnerabilities (CVEs) are in installed packages, on which
systems, and whether the distribution has an update for them. They also appear as a tab on every
host page.

**Where the data comes from:** Lighthouse matches against the security data of the distributions
themselves, not against upstream versions. Debian, for example, fixes CVE-2024-6119 in
`3.0.14-1~deb12u2` without moving to OpenSSL 3.0.15. A comparison with "< 3.0.15" would wrongly report
almost every host as vulnerable.

| Distribution | Source (via [OSV.dev](https://osv.dev)) | Matched by |
|---|---|---|
| Debian, Ubuntu | Debian Security Tracker, Ubuntu CVE Tracker | source package + Debian version |
| Alpine | Alpine secdb | origin package + apk version |
| Rocky, AlmaLinux, RHEL | RLSA / ALSA / RHSA | binary RPM + `epoch:version-release` |
| Fedora, Arch, Void, … | no data in OSV | shown as "not covered" |

In addition, the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) marks
vulnerabilities that are known to be actively exploited. They are listed at the top.

**How it works:**
1. Every 6 hours the worker loads the changes. The first time it downloads the distribution's full
   data set (Debian ~90 MB, Ubuntu ~850 MB, the others < 30 MB).
2. Only the releases running in the fleet are stored (e.g. Debian 12 and 13). When a host with a new
   release shows up, its data is loaded automatically.
3. After every scan and every update the worker matches the host's packages. New and fixed
   vulnerabilities are recorded in the history (`vulnerability`).

**Details:**
- **Packages in containers:** Containers are checked against their own operating system. Kernel
  packages in containers (`linux-libc-dev`, `kernel-headers`) are ignored, since the host's kernel runs.
- **Severity:**
  - Shown is the distribution's rating (Debian urgency, Ubuntu priority, Red Hat impact).
  - Without one, the severity is computed from CVSS.
  - Debian's "unimportant" is hidden by default.
- **"No fix yet":** The distribution knows the vulnerability but has no update yet, or does not plan
  one (e.g. Debian "no-dsa").

```bash
uv run lighthouse-admin cve-sync --wait      # update now and wait
uv run lighthouse-admin cve-sync --full      # reload everything
```

## Automatic updates

Lighthouse can trigger an update per host or container, e.g. a GitLab pipeline or an AWX job template.
It schedules the update in maintenance windows and afterwards checks with a fresh scan whether the
vulnerabilities are really gone. Set it up under *Updates* (webhooks, maintenance windows,
notifications) and on the host page (card *Automatische Updates*).

**Life of an update run:**

```
Vulnerability with fix ≥ threshold ─► scheduled for the next maintenance window   (mode "with approval": waits for an admin)
  60 min before:     request a pre-scan ─► already fixed by hand? ─► "obsolete", no call
  window start:      call the webhook ─► pipeline runs
  pipeline done:     callback ─► Lighthouse requests a scan ─► the agent scans (polls every 5 min)
  result:            "fixed", "partially fixed" or "failed"
```

- **Mode per host/container:**
  - *Off*: manual only, via *Update jetzt auslösen* or *Im nächsten Fenster*.
  - *With approval*: Lighthouse schedules, an admin approves.
  - *Automatic*: Lighthouse triggers on its own.
- **What gets scheduled:** Automatically only vulnerabilities for which the distribution already has
  a fix, from the configured severity up. Actively exploited vulnerabilities (KEV) can optionally
  always be included and, if desired, run immediately instead of waiting for the window.
- **One run per target:** New vulnerabilities are added to the run that has not started yet. One
  webhook call receives all packages of the target.
- **Obsolete:** If a vulnerability is fixed before the start (manual update, unattended-upgrades), it
  drops out of the run. If nothing is left, the run is dropped.
- **No endless loop:** Whatever failed or was cancelled with the same fix version is not scheduled
  automatically again. Use *Erneut versuchen* (retry) for that.
- **Missed window:** If no worker was running at the start of the window, the run moves to the next
  window instead of being triggered outside of it.
- **Containers:** Containers have their own policy, usually with a different webhook (rebuild the
  image, `docker compose pull`). The host's agent performs the scan.

### Webhooks

A webhook is an HTTP call with placeholders in URL, headers and body. Values that differ per host, such
as a GitLab project ID or a trigger token, are defined as **variables** and set in the host's policy
(`{{ vars.project_id }}`). There are templates for GitLab pipeline triggers, AWX/AAP job templates and
custom JSON endpoints.

| Placeholder | Content |
|---|---|
| `host.hostname`, `host.fqdn`, `host.ips`, `host.os` | The machine running the agent (for containers: the host) |
| `container.name`, `.image`, `.runtime` | Containers only, empty otherwise |
| `target.name` | `web01` or `web01/app` |
| `packages`, `source_packages`, `cves`, `items` | Packages to update, CVEs, details per vulnerability |
| `callback.url`, `callback.token` | Callback (see below) |
| `remediation.id`, `remediation.url`, `test`, `vars.*` | Run, test call, variables |

- **JSON body:** A field that consists of a single placeholder gets the real value, e.g. a list.
  Placeholders are never part of the JSON source text, so values cannot change the structure.
- **Filters:** They turn values into text: `| join` (with spaces), `| csv`, `| lines`, `| json` and
  `| text`. GitLab expects text only in `variables`, e.g. `"{{ packages | join }}"`.
- **Secrets:** Secret headers and variables are stored encrypted, never displayed and masked in previews
  and logs. The key comes from `LIGHTHOUSE_SECRET_KEY` (a Fernet key). Without it, Lighthouse creates
  `./lighthouse-secret.key` on first use. Workers on other machines need the same key. If it is lost,
  the secrets have to be entered again.
- **Preview and test:** *Vorschau* shows the finished call for a host. *Test senden* really calls the
  webhook, with `test = true` and without a callback token.

### Callback

With *Pipeline meldet sich zurück* every call gets a callback URL and a one-time token. At the end the
pipeline calls this URL. Lighthouse then requests a scan, and the agent scans at its next poll (every
5 minutes).

```bash
curl -X POST "$LH_CALLBACK_URL" -H "Authorization: Bearer $LH_CALLBACK_TOKEN" \
  -H "Content-Type: application/json" -d '{"status": "success", "url": "'"$CI_PIPELINE_URL"'"}'
# status: running (optional), success or failed (+ "message")
```

- **Examples:** For GitLab CI (`after_script` with `$CI_JOB_STATUS`) and Ansible (`uri` module) they are
  shown in the webhook editor.
- **Without callback:** The scan is requested after a fixed waiting time.
- **Deadline:** If neither a callback nor a scan arrives before the configured deadline (default
  2 hours), the run counts as failed.

This needs the poll timer `lighthouse-agent-poll.timer` (agent 0.4.0 or later), which the installer
sets up. It sends a small request to `GET /api/v1/agent/poll` every 5 minutes and scans only when
Lighthouse asks for it. Without systemd, `/etc/cron.d/lighthouse-agent-poll` does this, on Alpine
`/etc/periodic/15min`. In `agent.conf` the poll can be switched off with `poll = false`. Older agents
verify the update only at the daily scan. The *Jetzt scannen* button on the host page uses the same path.

### Notifications

When an update is scheduled that contains vulnerabilities from the configured threshold up, a mail goes
out immediately to the recipient list under *Updates → Benachrichtigungen*.
- **Content:** the scheduled time, the CVEs and the packages. The mail is also sent when the update
  still waits for approval.
- **Thresholds:** *critical*, *critical or KEV* (default), *high or above* and *high or above or KEV*.
- **Rescheduled runs:** a short mail with the new time.
- **Sending:** by the worker (job `mail.send`, with retries).

| Variable | Meaning |
|---|---|
| `LIGHTHOUSE_SMTP_HOST`, `_PORT` (587), `_USER`, `_PASSWORD` | Mail server; no host means no mail |
| `LIGHTHOUSE_SMTP_SECURITY` | `starttls` (default), `ssl` or `none` |
| `LIGHTHOUSE_MAIL_FROM` | Sender |
| `LIGHTHOUSE_TIMEZONE` | Time zone of maintenance windows and mails (default `Europe/Vienna`) |
| `LIGHTHOUSE_PUBLIC_URL` | For links in mails and the callback URL; otherwise the URL an admin last opened Lighthouse with |

## Agent

In the web interface under *Hosts → Host hinzufügen*, copy the command and run it on the new host:

```bash
curl -fsSL https://lighthouse.example.org/api/v1/agent/install.sh | sudo sh -s -- lhe_…
```

- **What the command does:**
  - It installs the agent to `/usr/local/lib/lighthouse` and creates `/etc/lighthouse/agent.conf`.
  - It sets up a daily systemd timer (without systemd: `/etc/cron.daily`, or `/etc/periodic/daily` on
    Alpine), plus a poll timer that asks every 5 minutes whether Lighthouse wants a scan (see
    [Automatic updates](#automatic-updates)).
  - Then the host registers and runs its first scan.
- **Live status:** The dialog shows when the host has registered and the first scan has arrived.
- **The `lhe_…` token:** It is valid for 1 hour to 7 days, for any number of hosts, and can be revoked
  in the dialog. After registration the installer removes it from the config; from then on the host
  authenticates with its own token.
- **Running it again:** Without a token (`… | sudo sh -s --`) only the agent is updated; config and
  registration are kept.
- **Host already registered, token lost** (e.g. reinstalled with the same machine-id): The dialog shows
  this. *Altes Token sperren* and running the command again registers the host anew.
- Tested with fresh containers of Debian 12, Alpine 3.20 and Rocky 9. Requires `python3` ≥ 3.6.
- Set `LIGHTHOUSE_PUBLIC_URL` when the server runs behind a reverse proxy. Otherwise the command
  contains the address the browser uses to reach the server.

**Self-update:** From agent 0.5.0 on, the agent updates itself.
- **How it works:** At every poll (every 5 minutes) and every scan the server announces version and
  SHA-256 checksum of the agent it hands out. If it is newer, the agent downloads
  `/api/v1/agent/lighthouse_agent.py`, replaces itself and restarts with the same arguments. A
  requested scan then already runs with the new version.
- **Checks:** The file is only replaced when checksum and version number match and the code compiles
  with the host's Python (protection against syntax an old Python does not know). If anything goes
  wrong, the current version keeps running, and the same version is not tried again for 6 hours
  (`/var/lib/lighthouse/agent-update.failed`).
- **Agent file only:** Older versions are never installed. Systemd units and config change only when
  the installer runs again.
- **Switching it off:** Centrally with `LIGHTHOUSE_AGENT_AUTO_UPDATE=false`, per host with
  `auto_update = false` in `agent.conf`.
- **Older agents:** Agents up to 0.4.0 cannot update themselves yet. They need the install command once.

Scan immediately and view the log:

```bash
sudo systemctl start lighthouse-agent
journalctl -u lighthouse-agent -n 20
```

Automated (Ansible or similar) with the global `LIGHTHOUSE_ENROLLMENT_KEY` instead of a token from the
dialog: `… | sudo sh -s -- <ENROLLMENT_KEY>`, or from the repository
`sudo agent/install.sh <server> <ENROLLMENT_KEY>`.

Testing without installation:

```bash
python3 agent/lighthouse_agent.py --dry-run -c /dev/null     # print the report as JSON only
python3 agent/lighthouse_agent.py -c ./agent.conf             # own config with server_url, enrollment_key, token_file
```

Flow:

1. On its first run the agent registers with `enrollment_key` (install token or global key) and
   `/etc/machine-id`. It receives a token per host and stores it in `/var/lib/lighthouse/token`
   (mode 0600).
2. From then on it sends the complete report (gzip) to `POST /api/v1/agent/scan` on every scan.
3. If the token is revoked (`POST /api/v1/hosts/{id}/revoke-token`), the scan fails with 401.
   `lighthouse_agent.py --reregister` then fetches a new token.

The agent must run as **root**; otherwise process names of ports, `sshd -T` and the packages inside
containers are missing (the container root file systems are read via `/proc/<pid>/root`).

Supported: dpkg (Debian/Ubuntu), rpm (RHEL/Rocky/Alma/Fedora), pacman (Arch), apk (Alpine). Package
managers inside containers are detected independently of the host. Docker and Podman are only queried
when they are actually in use (a running Docker daemon, Podman storage with containers), so an unused
Podman, as preinstalled on Fedora, does not cause errors.

Ports on `127.0.0.1`/`::1` in the kernel's ephemeral range (`ip_local_port_range`, usually
32768–60999) are not reported. IDEs, language servers and browsers open a new random port there on
every start, which would fill the history with `added`/`removed`. Switch this off with
`ignore_ephemeral_loopback_ports = false`.

## Data model

| Table | Content |
|---|---|
| `host` | Hosts **and** containers (`kind`, `parent_id` → host). OS, kernel, virtualization, image, state, agent token (hashed) |
| `package` | Installed packages incl. source package (for CVE matching). Several versions per package possible (kernel) |
| `service` | systemd units (service/timer/socket), state, binary, owning package |
| `cron_job` | crontab, cron.d, user crontabs, cron.daily/… |
| `host_setting` | Key/value: `updates.auto_enabled`, `system.reboot_required`, `ssh.permit_root_login`, `hw.*` … |
| `network_interface`, `ip_address` | Interfaces and addresses; addresses reference `subnet` |
| `subnet` | Global list of subnets, created automatically during scans; name/VLAN editable via `PATCH` |
| `port` | Open ports; for containers incl. the mapping to the host (`published_address:published_port`) |
| `scan` | One entry per received report (duration, errors, number of changes) |
| `change_event` | **History**: `added` / `changed` / `removed` per element with timestamp |
| `app_user`, `user_session` | Users (local/Entra, role) and browser sessions |
| `enrollment_token`, `enrollment_host` | Install tokens from "Add host" and which hosts used them |
| `vuln_record`, `vuln_affected`, `vuln_record_cve` | OSV records: affected packages and version ranges per release, related CVEs |
| `cve` | Per CVE: description, CVSS, actively exploited (KEV) |
| `vuln_finding` | Current state: host + CVE + package, installed and fixing version |
| `feed_state` | State of the data sources (last update, loaded releases, errors) |
| `job`, `job_schedule`, `worker` | Job queue, recurring jobs, active workers |
| `network_scan_config` | Network scan per host: enabled, networks, ports, result of the last run |
| `discovered_device` | Devices found per subnet: IP, MAC, DNS name, open ports, name/hidden |
| `update_webhook`, `maintenance_window` | Webhooks (templates, encrypted secrets, variables) and maintenance windows |
| `update_policy` | Per host/container: mode, webhook + variable values, window, threshold |
| `remediation`, `remediation_item`, `remediation_event` | Update runs: state, vulnerabilities with result, log |
| `app_setting` | Settings made in the web interface (notifications) |

### History

The current-state tables always contain exactly what the last scan reported. Every difference from
the previous state is written as a row to `change_event`. A value is valid from `recorded_at` until the
next entry with the same `entity_key`, e.g. `dpkg:openssl:amd64`. A scan without changes only writes
one row to `scan`.

```
GET /api/v1/hosts/1/history?entity_key=dpkg:openssl:amd64
GET /api/v1/hosts/1/history/state?entity_type=package&entity_key=dpkg:openssl:amd64&at=2026-03-01T00:00:00
```

Special cases:
- Containers are identified by **runtime + name**. When a container is recreated (new ID, new image),
  its history is kept, and the image change appears as `changed`. Containers that disappear are set to
  `is_active=false`, not deleted.
- An area the agent could not collect (missing from the report or listed in `errors`) is not compared.
  A broken collector therefore deletes no data. Containers of a runtime that could not be queried
  (`errors["containers:podman"]`) are kept as well.
- `updates.pending_count` and `updates.security_pending_count` are updated but not written to the
  history, since they change almost daily.

## API (selection)

All endpoints except `/api/v1/agent/*`, `/api/v1/auth/*` and `/health` require authentication: the
web interface's session cookie or `Authorization: Bearer <ADMIN_TOKEN>`. Write requests with the cookie
additionally need the header `X-Requested-With: lighthouse` (CSRF protection).

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/hosts` | Hosts/containers, filters `kind`, `os_id`, `parent_id`, `q`, `include_inactive` |
| `GET /api/v1/hosts/{id}` | Details incl. containers and counts |
| `GET /api/v1/hosts/{id}/{packages,services,cronjobs,settings,interfaces,addresses,ports}` | Current state |
| `GET /api/v1/hosts/{id}/history`, `/history/state`, `/scans` | History |
| `GET /api/v1/packages?name=openssl` / `?source_name=openssl` | Which version is installed where |
| `GET /api/v1/packages?source_name=openssl&version=<3.0.15` | Version ranges (see below) |
| `GET /api/v1/packages/versions?name=openssl` | Version distribution |
| `GET /api/v1/services?name=nginx`, `GET /api/v1/ports?port=443` | Where does which service run |
| `GET /api/v1/subnets`, `PATCH /api/v1/subnets/{id}`, `GET /api/v1/subnets/{id}/hosts` | Subnets |
| `POST /api/v1/hosts/{id}/revoke-token`, `DELETE /api/v1/hosts/{id}` | Administration (admin) |
| `POST /api/v1/auth/login`, `/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/password` | Login |
| `GET/POST /api/v1/users`, `PATCH/DELETE /api/v1/users/{id}`, `DELETE /api/v1/users/{id}/sessions` | Users (admin) |
| `POST /api/v1/enrollment-tokens`, `GET`/`DELETE /api/v1/enrollment-tokens/{id}` | Install tokens and registration status (admin) |
| `GET /api/v1/agent/install.sh`, `GET /api/v1/agent/lighthouse_agent.py` | Installer and agent (public, no secrets inside) |
| `GET /api/v1/vulns?severity=critical,high&fixable=true&kev=true` | CVEs grouped, sorted by actively exploited, severity, number of hosts |
| `GET /api/v1/vulns/summary`, `/vulns/hosts`, `/vulns/{CVE-ID}` | Key figures, findings per host, details of a CVE |
| `GET /api/v1/hosts/{id}/vulns` | Findings of a host |
| `GET /api/v1/vulns-feeds`, `POST /api/v1/vulns-feeds/sync` | Data sources and workers; start an update (admin) |
| `GET /api/v1/jobs`, `/jobs/status`, `POST /api/v1/jobs/{id}/retry` | Job queue (admin) |
| `GET`/`PUT /api/v1/hosts/{id}/network-scan` | Network scan of a host: settings (PUT: admin) and last result |
| `GET /api/v1/devices?unknown_only=true`, `PATCH`/`DELETE /api/v1/devices/{id}` | Devices found; name/hide (admin) |
| `GET /api/v1/agent/config`, `GET /api/v1/agent/poll` | Settings for the agent; does Lighthouse want a scan? Agent version (host token) |
| `GET`/`POST`/`PUT`/`DELETE /api/v1/update-webhooks`, `POST …/{id}/preview`, `…/{id}/test` | Webhooks (write: admin) |
| `GET`/`POST`/`PUT`/`DELETE /api/v1/maintenance-windows` | Maintenance windows with their next dates |
| `GET`/`PUT /api/v1/hosts/{id}/update-policy` | Update policy of a host/container, running and last runs |
| `POST /api/v1/hosts/{id}/remediations` (`{"when": "now"\|"window", "cves": […]}`), `POST …/request-scan` | Schedule/trigger an update manually, request a scan (admin) |
| `GET /api/v1/remediations?status=open\|approval\|failed`, `GET /api/v1/remediations/{id}` | Update runs with vulnerabilities and log |
| `POST /api/v1/remediations/{id}/approve`, `/cancel`, `/retry` | Approve, cancel, retry (admin) |
| `POST /api/v1/remediations/{id}/callback` | Callback of the pipeline (`Bearer lhr_…` from the webhook) |
| `GET`/`PUT /api/v1/notifications`, `POST …/test` | Recipients and threshold of the mails, test mail (admin) |

### Version ranges

`version` and `source_version` of `GET /api/v1/packages` accept an exact version or conditions with
`<`, `<=`, `>`, `>=`, `=`, `!=`, several separated by commas (all must match):

```bash
curl -G -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/packages \
     --data-urlencode "name=nginx" --data-urlencode "version=>=1.24,<1.26.3"
```

- Versions are compared by the rules of the respective package manager (dpkg, rpm, pacman, apk), e.g.
  `3.0.15-1~deb12u1` < `3.0.15-1` or `1.0_rc1` < `1.0` (apk). The implementation
  ([versions.py](server/lighthouse/services/versions.py)) was checked with about 50,000 version pairs
  against `dpkg --compare-versions`, `rpm.labelCompare`, `vercmp` and `apk version -t`.
- Epoch and Debian revision/RPM release are only compared if the condition contains them: `<3.13.0`
  also finds `1:3.2.2-9.el10`, and `<=3.0.15` finds `3.0.15-1~deb12u1`.
- Results are sorted by package and version.
- Use `--data-urlencode`: a `+` in versions (`+deb12u1`) would otherwise arrive as a space.

## Tests

```bash
uv run pytest
# against MariaDB (own, empty test database: the tests drop all tables!)
LIGHTHOUSE_TEST_DATABASE_URL="mysql+pymysql://…/lighthouse_test?charset=utf8mb4" uv run pytest
```

---

<a id="deutsch"></a>

# Lighthouse (Deutsch)

*English version: [above](#english)*

Inventar für Linux-Server und -Clients: Betriebssystem, Kernel, installierte Pakete, systemd-Units,
Cronjobs, Einstellungen (Autoupdate, SSH, SELinux …), IP-Adressen und Subnetze, offene Ports sowie
Docker-/Podman-Container. Alle Änderungen landen in einer Historie. Ein CVE-Tracker gleicht die Pakete
mit den Sicherheitsdaten der Distributionen ab, und Lighthouse kann Updates per Webhook anstoßen und
danach per Scan prüfen.

- **Server:** FastAPI + SQLModel, SQLite (Standard) oder MariaDB, Migrationen mit Alembic
- **Agent:** ein Python-Skript ohne Abhängigkeiten (Python ≥ 3.6), läuft täglich als systemd-OneShot
- **Worker:** Hintergrundprozess für CVE-Daten, Abgleich, Update-Läufe und Mails, beliebig oft startbar

## Server

```bash
uv sync --all-extras                 # inkl. pymysql für MariaDB
cp .env.example .env
uv run alembic upgrade head
uv run lighthouse-admin create-user <name>    # erster Admin, fragt nach dem Passwort
uv run uvicorn lighthouse.main:app --host 0.0.0.0 --port 8000
uv run lighthouse-worker                      # zweites Terminal / eigener Dienst, siehe Worker
```

Webinterface: `http://localhost:8000/`, API-Doku: `http://localhost:8000/docs`

Konfiguration über Umgebungsvariablen oder `.env` (alle stehen in `.env.example`):

| Variable | Bedeutung |
|---|---|
| `LIGHTHOUSE_DATABASE_URL` | `sqlite:///./lighthouse.db` oder `mysql+pymysql://user:pw@host/lighthouse?charset=utf8mb4` |
| `LIGHTHOUSE_ENROLLMENT_KEY` | Optional: gemeinsamer Schlüssel für die Registrierung per Automatisierung (Ansible …); leer = aus |
| `LIGHTHOUSE_PUBLIC_URL` | Adresse, unter der Agents den Server erreichen (für den Installationsbefehl); leer = aus der Anfrage |
| `LIGHTHOUSE_ADMIN_TOKEN` | Optional: Bearer-Token mit Admin-Rechten für Skripte/curl (leer = aus) |
| `LIGHTHOUSE_SESSION_IDLE_MINUTES` / `_SESSION_MAX_HOURS` | Abmeldung nach Inaktivität (480 min) bzw. spätestens nach 168 h |
| `LIGHTHOUSE_COOKIE_SECURE` | `Secure`-Flag des Sitzungs-Cookies; Standard: nur bei Aufruf über https |
| `LIGHTHOUSE_LOCAL_LOGIN` | `false` erlaubt nur noch die Anmeldung über Microsoft |
| `LIGHTHOUSE_ENTRA_*`, `LIGHTHOUSE_PUBLIC_URL` | Microsoft-Entra-Anmeldung, siehe [Benutzer und Anmeldung](#benutzer-und-anmeldung) |
| `LIGHTHOUSE_CVE_SYNC_HOURS` | Abstand der CVE-Aktualisierung in Stunden (6), `0` = nur manuell |
| `LIGHTHOUSE_CVE_INCLUDE_NEGLIGIBLE` | Auch CVEs, die die Distribution als irrelevant einstuft (Debian „unimportant“); Standard aus |
| `LIGHTHOUSE_NETWORK_STALE_DAYS` | Geräte aus dem Netzwerkscan, die so viele Tage nicht gefunden wurden, werden ausgeblendet (7) |
| `LIGHTHOUSE_OSV_URL`, `LIGHTHOUSE_CVE_TMP_DIR` | OSV-Spiegel statt osv-vulnerabilities.storage.googleapis.com; Verzeichnis für Downloads (Ubuntu ~1 GB) |
| `LIGHTHOUSE_AGENT_AUTO_UPDATE` | Agents aktualisieren sich auf die Version, die der Server ausliefert (Standard an) |
| `LIGHTHOUSE_SECRET_KEY`, `LIGHTHOUSE_TIMEZONE`, `LIGHTHOUSE_SMTP_*` | Siehe [Automatische Updates](#automatische-updates) |

**MariaDB:** Die Datenbank leer anlegen (`CREATE DATABASE lighthouse`), dann `alembic upgrade head`.
Die Tabellen werden mit `utf8mb4_bin` erzeugt. Eindeutige Schlüssel unterscheiden damit Groß- und
Kleinschreibung, wie in SQLite.

**Schema ändern:** Modell in `server/lighthouse/models/` anpassen, dann
`uv run alembic revision --autogenerate -m "…"` ausführen, die erzeugte Migration prüfen und
`uv run alembic upgrade head` ausführen.

## Webinterface

`http://localhost:8000/` (leitet auf `/ui/` weiter). Anmeldung mit Benutzername und Passwort oder über
Microsoft, siehe [Benutzer und Anmeldung](#benutzer-und-anmeldung).

- **Nodemap:** Subnetze, Hosts und Container als Graph, dazu unbekannte Geräte aus dem Netzwerkscan
  als „?“ mit IP und offenen Ports. Ein Klick auf einen Knoten zeigt Details,
  ein Doppelklick öffnet die Host-Seite. Docker-, Podman- und libvirt-Netze (`docker0`, `br-…`,
  `podman…`, `virbr…`) haben auf jedem Host dieselben Adressen und werden deshalb pro Host als lokales
  Netz (gestrichelt) gezeichnet, statt alle Docker-Hosts miteinander zu verbinden.
  Container und diese lokalen Netze sind im Host eingeklappt („+2 Container“) und fächern auf, sobald
  man den Host anwählt oder die Kartensuche etwas darin findet. Beim Herauszoomen bleiben die Knoten
  erkennbar, weil sie langsamer schrumpfen als die Karte.
- **Suche** (Taste `/`): Hosts, Container, Images, Betriebssysteme, Pakete, Dienste, IP-Adressen und
  Ports. `openssl <3.0.15` springt direkt zur Paketsuche mit Versionsbereich.
- **Pakete:** Installationen eines Pakets über alle Systeme mit Versionsverteilung.
- **Hosts:** Liste mit Filtern (Typ, OS, Name/Image), Container stehen gruppiert und einklappbar unter
  ihrem Host. Die Detailseite zeigt Pakete, Dienste, Ports, Adressen, Interfaces, Cronjobs, Einstellungen,
  Historie und Scans. Admins können dort das Agent-Token sperren oder den Host löschen.
- **Host hinzufügen** (Hosts-Seite, nur Admins): Installationsbefehl kopieren, Registrierung live
  verfolgen, siehe [Agent](#agent-1).
- **Schwachstellen**, **Updates:** siehe [CVE-Tracker](#cve-tracker-1) und [Automatische Updates](#automatische-updates).
- **Benutzer** (nur Admins): Benutzer anlegen, Rolle ändern, deaktivieren, Passwort zurücksetzen,
  überall abmelden. **Mein Konto** (Klick auf den Namen): eigenes Passwort ändern.

Das Interface ist ohne Build-Schritt gebaut: Vue 3 und Cytoscape.js liegen unter
`server/lighthouse/web/vendor/` und werden vom Server mit ausgeliefert, es braucht also weder Node.js
noch Internetzugang. Die Seiten liegen in `server/lighthouse/web/js/views/`.

## Benutzer und Anmeldung

Rollen: **Admin** (alles, inkl. Benutzerverwaltung, Token sperren, Hosts löschen, Subnetze pflegen) und
**Leser** (nur lesen).

**Lokale Benutzer** melden sich mit Passwort an (mind. 10 Zeichen, gespeichert als scrypt-Hash). Den
ersten Admin legt man auf dem Server an, weitere im Webinterface unter *Benutzer*:

```bash
uv run lighthouse-admin create-user markus                  # Rolle admin, fragt nach dem Passwort
uv run lighthouse-admin create-user anna --role viewer
uv run lighthouse-admin set-password markus                 # Passwort vergessen
uv run lighthouse-admin list-users
```

Nach 10 Fehlversuchen für einen Benutzernamen (bzw. 50 von einer IP) innerhalb von 15 Minuten ist die
Anmeldung vorübergehend gesperrt.

**Sitzungen:** Nach der Anmeldung setzt der Server ein HttpOnly-Cookie. In der Datenbank (`user_session`)
steht nur dessen SHA-256-Hash. Wird ein Benutzer deaktiviert, gelöscht oder bekommt er ein neues Passwort,
werden seine Sitzungen sofort beendet. Hinter einem Reverse-Proxy mit TLS uvicorn mit
`--proxy-headers --forwarded-allow-ips=<proxy-ip>` starten, damit das Cookie das `Secure`-Flag bekommt
(oder `LIGHTHOUSE_COOKIE_SECURE=true` setzen).

### Microsoft Entra ID (SSO)

1. Entra Admin Center → *App-Registrierungen* → *Neue Registrierung*: Name „Lighthouse“, *Nur Konten in
   diesem Organisationsverzeichnis*, Umleitungs-URI Plattform **Web**:
   `https://lighthouse.example.org/api/v1/auth/entra/callback`.
   Lokal zum Testen geht auch `http://localhost:8000/api/v1/auth/entra/callback`.
2. *Zertifikate & Geheimnisse* → *Neuer geheimer Clientschlüssel*. Den **Wert** als
   `LIGHTHOUSE_ENTRA_CLIENT_SECRET` eintragen und das Ablaufdatum notieren.
3. In der `.env`:
   ```
   LIGHTHOUSE_PUBLIC_URL=https://lighthouse.example.org
   LIGHTHOUSE_ENTRA_TENANT_ID=<Verzeichnis-ID (Mandant)>
   LIGHTHOUSE_ENTRA_CLIENT_ID=<Anwendungs-ID (Client)>
   LIGHTHOUSE_ENTRA_CLIENT_SECRET=<Wert des Geheimnisses>
   ```
   Danach zeigt die Anmeldeseite *Mit Microsoft anmelden*.

Welche Entra-Benutzer hinein dürfen und mit welcher Rolle, regelt `LIGHTHOUSE_ENTRA_ROLE_SOURCE`:

- **`local`** (Standard): Rollen werden in Lighthouse gepflegt. Ein Admin legt den Benutzer unter
  *Benutzer → Microsoft Entra* mit seinem Anmeldenamen (UPN, z. B. `max.muster@firma.at`) an. Bei der
  ersten Anmeldung wird das Konto über die Entra-Objekt-ID fest verknüpft. Unbekannte Benutzer werden
  abgewiesen. Mit `LIGHTHOUSE_ENTRA_DEFAULT_ROLE=viewer` werden sie stattdessen als Leser angelegt.
  Dann sollte in Entra unter *Unternehmensanwendungen → Lighthouse → Eigenschaften* die Option
  *Zuweisung erforderlich* aktiv sein, sonst kommt jeder im Tenant hinein.
- **`claims`**: Rollen kommen aus Entra. In der App-Registrierung unter *App-Rollen* die Rollen
  `Lighthouse.Admin` und `Lighthouse.Viewer` anlegen (Mitgliedstyp: Benutzer/Gruppen) und unter
  *Unternehmensanwendungen → Lighthouse → Benutzer und Gruppen* zuweisen. Die Rolle wird bei jeder
  Anmeldung übernommen, ohne Rolle wird der Benutzer abgewiesen. Die Rollennamen sind über
  `LIGHTHOUSE_ENTRA_ADMIN_ROLE` / `_VIEWER_ROLE` änderbar.

Ein Entra-Login übernimmt nie ein lokales Passwort-Konto mit demselben Namen.

Technik: OpenID Connect (Authorization Code Flow mit PKCE und Client-Secret). Das ID-Token wird gegen
die Signaturschlüssel des Tenants geprüft, außerdem Aussteller, Audience, Ablauf und Nonce.

## Netzwerkscan

Optional findet der Agent auch Geräte **ohne** Agent: Drucker, Switches, IoT-Geräte, vergessene Server.
Eingeschaltet wird er pro Host im Webinterface (Host-Seite → *Netzwerkscan*, nur Admins). Der Agent holt
sich die Einstellung bei jedem Lauf vom Server, also ab dem nächsten täglichen Lauf oder sofort mit
`systemctl start lighthouse-agent`.

**Ablauf:**
1. **Netze:** Standard sind die eigenen IPv4-Netze des Hosts. Docker-, Podman-, libvirt- und VPN-Netze
   werden nie automatisch gescannt. Alternativ trägt man eigene Netze ein.
2. **Grenzen:** höchstens /22 (1024 Adressen) pro Netz und 4096 Adressen insgesamt. Größere Netze bitte in
   Teilnetzen angeben.
3. **Geräte finden:** per ICMP-Ping (als root, über einen Raw-Socket), TCP-Verbindungsversuche (auch ein
   „Verbindung abgelehnt“ verrät ein Gerät) und die ARP-Tabelle des Kernels. Daher kommt auch die MAC-Adresse.
4. **Ports prüfen:** Gefundene Geräte werden auf rund 70 häufige TCP-Ports geprüft (SSH, HTTP(S), SMB, RDP,
   Datenbanken, Drucker, MQTT, Kubernetes …), alternativ auf eine eigene Liste. Dazu kommt der DNS-Name per
   Reverse-Lookup.
5. **Dauer:** Ein /24 dauert typischerweise 5–30 Sekunden.

**Auswertung:**
- **Unbekannt:** ist ein Gerät, dessen IP keinem inventarisierten Host oder Container gehört. Auf der
  Nodemap hängt es als „?“ an seinem Subnetz, mit Name, IP und offenen Ports.
- **Detail-Panel:** zeigt MAC-Adresse, DNS-Namen, Zeitpunkte und den Host, der das Gerät gefunden hat.
  Bekannte Geräte lassen sich dort benennen (Monitor-Symbol statt „?“) oder ausblenden.
- **Agent nachinstalliert:** Bekommt ein Gerät später einen Agent, verschwindet das Fragezeichen von selbst.
- **Veraltete Geräte:** Geräte, die länger als `LIGHTHOUSE_NETWORK_STALE_DAYS` (7) nicht mehr gefunden
  wurden, werden ausgeblendet.

Ohne Server testen, auch ohne aktivierten Scan:
`python3 agent/lighthouse_agent.py --dry-run -c /dev/null --network-scan 192.168.1.0/24`
(oder `--network-scan auto`).

Hinweis: Ein Portscan kann Intrusion-Detection-Systeme auslösen. Vorher mit den Netzverantwortlichen
abstimmen.

## Worker

Länger laufende Arbeit erledigt `lighthouse-worker`, nicht der Webserver: CVE-Daten laden und Hosts
abgleichen, Updates auslösen und prüfen, Mails verschicken. Die Aufgaben (Jobs) liegen in einer Tabelle der
vorhandenen Datenbank, es braucht also keine zusätzliche Infrastruktur.

```bash
uv run lighthouse-worker                     # alle Job-Arten, 2 Threads
uv run lighthouse-worker -c 4 --kinds 'cve.*'
uv run lighthouse-admin jobs                 # Queue, Fehler, aktive Worker
```

- **Skalierung:** Beliebig viele Worker, auch auf anderen Rechnern mit Zugriff auf die Datenbank. Jeder
  Job wird genau einem Worker zugeteilt. Echte Parallelität bietet MariaDB, bei SQLite reicht ein Worker.
- **Ausfallsicherheit:**
  - Ein abgestürzter Worker gibt seine Jobs nach Ablauf der Lease (`--lease`, Standard 5 Minuten) an
    die anderen ab.
  - Fehlgeschlagene Jobs werden mit wachsendem Abstand wiederholt.
  - `SIGTERM` lässt laufende Jobs fertig laufen.
- **Zeitpläne:** Wiederkehrende Jobs (CVE-Aktualisierung, Aufräumen) legt genau einer der Worker an.
- **Warnung:** Läuft kein Worker, zeigt die Seite *Schwachstellen* einen Hinweis.
- **Als Dienst:** Die Vorlage `deploy/lighthouse-worker@.service` startet mehrere Instanzen mit
  `systemctl enable --now lighthouse-worker@1 lighthouse-worker@2`. Pfad, Benutzer und Arbeitsverzeichnis
  vorher anpassen.

## CVE-Tracker

Menüpunkt *Schwachstellen*: welche bekannten Lücken (CVEs) in installierten Paketen stecken, auf welchen
Systemen und ob die Distribution ein Update dafür hat. Es gibt sie auch als Reiter auf jeder Host-Seite.

**Woher die Daten kommen:** Abgeglichen wird gegen die Sicherheitsdaten der Distributionen selbst, nicht
gegen Upstream-Versionen. Debian behebt z. B. CVE-2024-6119 in `3.0.14-1~deb12u2`, ohne auf OpenSSL 3.0.15
zu wechseln. Ein Vergleich mit „< 3.0.15“ würde fast jeden Host fälschlich als verwundbar melden.

| Distribution | Quelle (über [OSV.dev](https://osv.dev)) | Abgleich über |
|---|---|---|
| Debian, Ubuntu | Debian Security Tracker, Ubuntu CVE Tracker | Quellpaket + Debian-Version |
| Alpine | Alpine secdb | Origin-Paket + apk-Version |
| Rocky, AlmaLinux, RHEL | RLSA / ALSA / RHSA | Binär-RPM + `epoch:version-release` |
| Fedora, Arch, Void, … | keine Daten in OSV | werden als „nicht abgedeckt“ angezeigt |

Zusätzlich markiert der [CISA-KEV-Katalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
Lücken, die nachweislich aktiv ausgenutzt werden. Sie stehen in den Listen oben.

**Ablauf:**
1. Alle 6 Stunden lädt der Worker die Änderungen. Beim ersten Mal lädt er das komplette Paket der
   Distribution (Debian ~90 MB, Ubuntu ~850 MB, die übrigen < 30 MB).
2. Gespeichert werden nur die Releases, die in der Flotte laufen (z. B. Debian 12 und 13). Taucht ein
   Host mit einem neuen Release auf, werden dessen Daten automatisch nachgeladen.
3. Nach jedem Scan und jeder Aktualisierung gleicht der Worker die Pakete des Hosts ab. Neue und
   behobene Lücken landen in der Historie (`vulnerability`).

**Details:**
- **Pakete in Containern:** Container werden mit ihrem eigenen Betriebssystem geprüft. Kernel-Pakete in
  Containern (`linux-libc-dev`, `kernel-headers`) werden ignoriert, weil der Kernel des Hosts läuft.
- **Schwere:**
  - Angezeigt wird die Einstufung der Distribution (Debian-Urgency, Ubuntu-Priorität, Red-Hat-Impact).
  - Fehlt sie, wird die Schwere aus CVSS berechnet.
  - Debians „unimportant“ ist standardmäßig ausgeblendet.
- **„Noch kein Fix“:** Die Distribution kennt die Lücke, hat aber noch kein Update oder will keines
  liefern (z. B. Debian „no-dsa“).

```bash
uv run lighthouse-admin cve-sync --wait      # jetzt aktualisieren und warten
uv run lighthouse-admin cve-sync --full      # alles neu laden
```

## Automatische Updates

Lighthouse kann pro Host oder Container ein Update anstoßen, z. B. eine GitLab-Pipeline oder ein
AWX-Job-Template. Es plant das Update in Wartungsfenstern und prüft danach mit einem frischen Scan, ob
die Lücken wirklich weg sind. Eingerichtet wird es unter *Updates* (Webhooks, Wartungsfenster,
Benachrichtigungen) und auf der Host-Seite (Karte *Automatische Updates*).

**Ablauf eines Laufs:**

```
Lücke mit Fix ≥ Schwelle ─► geplant fürs nächste Wartungsfenster   (Modus „Mit Freigabe“: wartet auf einen Admin)
  60 Min. vorher:    Vorab-Scan anfordern ─► händisch schon behoben? ─► „hinfällig“, kein Aufruf
  Fensterbeginn:     Webhook aufrufen ─► Pipeline läuft
  Pipeline fertig:   Callback ─► Lighthouse fordert einen Scan an ─► der Agent scannt (Poll alle 5 Min.)
  Ergebnis:          „behoben“, „teilweise behoben“ oder „fehlgeschlagen“
```

- **Modus pro Host/Container:**
  - *Aus*: nur manuell über *Update jetzt auslösen* bzw. *Im nächsten Fenster*.
  - *Mit Freigabe*: Lighthouse plant, ein Admin gibt frei.
  - *Automatisch*: Lighthouse löst selbst aus.
- **Was geplant wird:** Automatisch werden nur Lücken eingeplant, für die die Distribution schon einen
  Fix hat, ab der eingestellten Schwere. Aktiv ausgenutzte Lücken (KEV) kommen optional immer dazu und
  laufen auf Wunsch sofort statt erst im Fenster.
- **Ein Lauf pro Ziel:** Neue Lücken kommen in den noch nicht gestarteten Lauf dazu. Ein Webhook-Aufruf
  bekommt alle Pakete des Ziels.
- **Hinfällig:** Ist eine Lücke vor dem Start schon behoben (händisches Update, unattended-upgrades),
  fällt sie aus dem Lauf. Ist nichts mehr übrig, entfällt der Lauf.
- **Keine Endlosschleife:** Was mit derselben Fix-Version fehlgeschlagen ist oder abgebrochen wurde,
  wird nicht noch einmal automatisch geplant. Dafür gibt es *Erneut versuchen*.
- **Verpasstes Fenster:** Lief zum Fensterbeginn kein Worker, wird der Lauf ins nächste Fenster
  verschoben und nicht außerhalb ausgelöst.
- **Container:** Container haben eine eigene Richtlinie, meist mit einem anderen Webhook (Image neu bauen,
  `docker compose pull`). Den Scan führt der Agent des Hosts aus.

### Webhooks

Ein Webhook ist ein HTTP-Aufruf mit Platzhaltern in URL, Headern und Body. Werte, die pro Host verschieden
sind, z. B. eine GitLab-Projekt-ID oder ein Trigger-Token, werden als **Variablen** definiert und in der
Richtlinie des Hosts gesetzt (`{{ vars.project_id }}`). Vorlagen gibt es für GitLab-Pipeline-Trigger,
AWX/AAP-Job-Templates und eigene JSON-Endpunkte.

| Platzhalter | Inhalt |
|---|---|
| `host.hostname`, `host.fqdn`, `host.ips`, `host.os` | Rechner mit dem Agent (bei Containern der Host) |
| `container.name`, `.image`, `.runtime` | nur bei Containern, sonst leer |
| `target.name` | `web01` bzw. `web01/app` |
| `packages`, `source_packages`, `cves`, `items` | zu aktualisierende Pakete, CVEs, Details pro Lücke |
| `callback.url`, `callback.token` | Rückmeldung (siehe unten) |
| `remediation.id`, `remediation.url`, `test`, `vars.*` | Lauf, Testaufruf, Variablen |

- **JSON-Body:** Ein Feld, das nur aus einem Platzhalter besteht, bekommt den echten Wert, z. B. eine Liste.
  Platzhalter sind dabei nie Teil des JSON-Quelltexts, Werte können die Struktur also nicht verändern.
- **Filter:** Sie machen Text daraus: `| join` (mit Leerzeichen), `| csv`, `| lines`, `| json` und `| text`.
  GitLab erwartet bei `variables` nur Text, also z. B. `"{{ packages | join }}"`.
- **Geheimnisse:** Geheime Header und Variablen werden verschlüsselt gespeichert, nie angezeigt und in
  Vorschau und Protokoll maskiert. Der Schlüssel kommt aus `LIGHTHOUSE_SECRET_KEY` (ein Fernet-Schlüssel).
  Ohne ihn erzeugt Lighthouse beim ersten Gebrauch `./lighthouse-secret.key`. Worker auf anderen Rechnern
  brauchen denselben Schlüssel. Geht er verloren, müssen die Geheimnisse neu eingegeben werden.
- **Vorschau und Test:** *Vorschau* zeigt den fertigen Aufruf für einen Host. *Test senden* ruft den
  Webhook wirklich auf, mit `test = true` und ohne Callback-Token.

### Rückmeldung (Callback)

Mit *Pipeline meldet sich zurück* bekommt jeder Aufruf eine Callback-URL und ein Einmal-Token. Am Ende
ruft die Pipeline diese URL auf. Dann fordert Lighthouse einen Scan an, und der Agent scannt bei seiner
nächsten Abfrage (alle 5 Minuten).

```bash
curl -X POST "$LH_CALLBACK_URL" -H "Authorization: Bearer $LH_CALLBACK_TOKEN" \
  -H "Content-Type: application/json" -d '{"status": "success", "url": "'"$CI_PIPELINE_URL"'"}'
# status: running (optional), success oder failed (+ "message")
```

- **Beispiele:** Für GitLab CI (`after_script` mit `$CI_JOB_STATUS`) und Ansible (`uri`-Modul) stehen
  sie im Webhook-Editor.
- **Ohne Callback:** Der Scan wird nach einer festen Wartezeit angefordert.
- **Frist:** Kommt bis zur eingestellten Frist (Standard 2 Stunden) keine Rückmeldung oder kein Scan,
  gilt der Lauf als fehlgeschlagen.

Dazu braucht der Agent ab Version 0.4.0 den Poll-Timer `lighthouse-agent-poll.timer`, den der
Installer einrichtet. Er stellt alle 5 Minuten eine kleine Anfrage an `GET /api/v1/agent/poll` und
scannt nur, wenn Lighthouse es verlangt. Ohne systemd übernimmt das `/etc/cron.d/lighthouse-agent-poll`
bzw. auf Alpine `/etc/periodic/15min`. In `agent.conf` lässt sich der Poll mit `poll = false`
abschalten. Ältere Agents prüfen das Update erst beim täglichen Scan. Der Button *Jetzt scannen* auf der
Host-Seite nutzt denselben Weg.

### Benachrichtigungen

Wird ein Update geplant, das Lücken ab der eingestellten Schwelle enthält, geht sofort eine Mail an die
Empfängerliste unter *Updates → Benachrichtigungen*. Sie enthält den geplanten Zeitpunkt, die CVEs und
Pakete und kommt auch, wenn das Update noch auf Freigabe wartet. Als Schwelle stehen zur Wahl:
*Kritisch*, *Kritisch oder KEV* (Standard), *Hoch oder höher* und *Hoch oder höher oder KEV*. Wird ein
Lauf verschoben, kommt eine kurze Mail mit der neuen Zeit. Verschickt werden die Mails vom Worker
(Job `mail.send`, mit Wiederholungen).

| Variable | Bedeutung |
|---|---|
| `LIGHTHOUSE_SMTP_HOST`, `_PORT` (587), `_USER`, `_PASSWORD` | Mailserver; ohne Host keine Mails |
| `LIGHTHOUSE_SMTP_SECURITY` | `starttls` (Standard), `ssl` oder `none` |
| `LIGHTHOUSE_MAIL_FROM` | Absender |
| `LIGHTHOUSE_TIMEZONE` | Zeitzone für Wartungsfenster und Mails (Standard `Europe/Vienna`) |
| `LIGHTHOUSE_PUBLIC_URL` | für Links in Mails und die Callback-URL; sonst die URL, mit der ein Admin Lighthouse zuletzt geöffnet hat |

## Agent

Im Webinterface unter *Hosts → Host hinzufügen* den Befehl kopieren und auf dem neuen Host ausführen:

```bash
curl -fsSL https://lighthouse.example.org/api/v1/agent/install.sh | sudo sh -s -- lhe_…
```

- **Was der Befehl macht:** Er installiert den Agent nach `/usr/local/lib/lighthouse`, legt
  `/etc/lighthouse/agent.conf` an und richtet einen täglichen systemd-Timer ein (ohne systemd:
  `/etc/cron.daily` bzw. `/etc/periodic/daily` auf Alpine). Dazu kommt ein Poll-Timer, der alle 5 Minuten
  fragt, ob Lighthouse einen Scan möchte (siehe [Automatische Updates](#automatische-updates)). Danach
  registriert sich der Host und startet den ersten Scan.
- **Live-Status:** Der Dialog zeigt, sobald sich der Host registriert und der erste Scan angekommen ist.
- **Das Token `lhe_…`:** Es gilt 1 Stunde bis 7 Tage für beliebig viele Hosts und lässt sich im Dialog
  sperren. Nach der Registrierung entfernt der Installer es aus der Config, ab dann meldet sich der Host
  mit seinem eigenen Token an.
- **Erneut ausführen:** Ohne Token (`… | sudo sh -s --`) wird nur der Agent aktualisiert, Config und
  Registrierung bleiben.
- **Host schon registriert, Token verloren** (z. B. neu aufgesetzt mit derselben machine-id): Der Dialog
  zeigt das an. Mit *Altes Token sperren* und erneutem Ausführen wird der Host neu registriert.
- Getestet mit frischen Containern von Debian 12, Alpine 3.20 und Rocky 9. Voraussetzung ist `python3` ≥ 3.6.
- `LIGHTHOUSE_PUBLIC_URL` setzen, wenn der Server hinter einem Reverse-Proxy läuft. Sonst steht im Befehl
  die Adresse, unter der der Browser den Server aufruft.

**Automatische Aktualisierung:** Ab Agent 0.5.0 aktualisiert sich der Agent selbst.
- **Ablauf:** Bei jedem Poll (alle 5 Minuten) und jedem Scan meldet der Server Version und
  SHA-256-Prüfsumme des Agents, den er ausliefert. Ist sie neuer, lädt der Agent
  `/api/v1/agent/lighthouse_agent.py`, ersetzt sich und startet mit denselben Argumenten neu. Ein
  angeforderter Scan läuft dann schon mit der neuen Version.
- **Prüfungen:** Ersetzt wird nur, wenn Prüfsumme und Versionsnummer der Datei stimmen und der Code mit
  dem Python des Hosts kompiliert (Schutz vor Syntax, die ein altes Python nicht kennt). Geht etwas
  schief, läuft die bisherige Version weiter, und dieselbe Version wird 6 Stunden lang nicht erneut
  versucht (`/var/lib/lighthouse/agent-update.failed`).
- **Nur die Agent-Datei:** Ältere Versionen werden nie eingespielt. Systemd-Units und Config ändern sich
  nur durch erneutes Ausführen des Installers.
- **Abschalten:** Zentral mit `LIGHTHOUSE_AGENT_AUTO_UPDATE=false`, pro Host mit `auto_update = false`
  in `agent.conf`.
- **Ältere Agents:** Agents bis 0.4.0 können sich noch nicht selbst aktualisieren. Sie brauchen einmal
  den Installationsbefehl.

Sofort scannen und Log ansehen:

```bash
sudo systemctl start lighthouse-agent
journalctl -u lighthouse-agent -n 20
```

Automatisiert (Ansible o. Ä.) mit dem globalen `LIGHTHOUSE_ENROLLMENT_KEY` statt eines Tokens aus dem Dialog:
`… | sudo sh -s -- <ENROLLMENT_KEY>` oder aus dem Repo `sudo agent/install.sh <server> <ENROLLMENT_KEY>`.

Ohne Installation testen:

```bash
python3 agent/lighthouse_agent.py --dry-run -c /dev/null     # Report nur als JSON ausgeben
python3 agent/lighthouse_agent.py -c ./agent.conf             # eigene Config mit server_url, enrollment_key, token_file
```

Ablauf:

1. Beim ersten Lauf registriert sich der Agent mit `enrollment_key` (Install-Token oder globaler Key) und `/etc/machine-id`.
   Er erhält ein Token pro Host und speichert es in `/var/lib/lighthouse/token` (Rechte 0600).
2. Danach sendet er bei jedem Scan den kompletten Report (gzip) an `POST /api/v1/agent/scan`.
3. Wird das Token gesperrt (`POST /api/v1/hosts/{id}/revoke-token`), schlägt der Scan mit 401 fehl.
   `lighthouse_agent.py --reregister` holt danach ein neues Token.

Der Agent muss als **root** laufen, sonst fehlen u. a. Prozessnamen bei Ports, `sshd -T` sowie die
Pakete in Containern (die Root-Dateisysteme werden über `/proc/<pid>/root` gelesen).

Unterstützt: dpkg (Debian/Ubuntu), rpm (RHEL/Rocky/Alma/Fedora), pacman (Arch), apk (Alpine).
Paketmanager in Containern werden unabhängig vom Host erkannt. Docker und Podman werden nur abgefragt,
wenn sie tatsächlich genutzt werden (laufender Docker-Daemon, Podman-Speicher mit Containern). Ein
unbenutztes Podman, wie es Fedora mitinstalliert, erzeugt also keine Fehler.

Ports auf `127.0.0.1`/`::1` im Ephemeral-Bereich des Kernels (`ip_local_port_range`, meist
32768–60999) werden nicht gemeldet. IDEs, Language-Server und Browser öffnen dort bei jedem Start einen
neuen Zufallsport, das würde die Historie mit `added`/`removed` füllen. Abschalten mit
`ignore_ephemeral_loopback_ports = false`.

## Datenmodell

| Tabelle | Inhalt |
|---|---|
| `host` | Hosts **und** Container (`kind`, `parent_id` → Host). OS, Kernel, Virtualisierung, Image, Status, Agent-Token (gehasht) |
| `package` | Installierte Pakete inkl. Quellpaket (für CVE-Abgleich). Mehrere Versionen pro Paket möglich (Kernel) |
| `service` | systemd-Units (service/timer/socket), Zustand, Binary, zugehöriges Paket |
| `cron_job` | crontab, cron.d, Benutzer-Crontabs, cron.daily/… |
| `host_setting` | Schlüssel/Wert: `updates.auto_enabled`, `system.reboot_required`, `ssh.permit_root_login`, `hw.*` … |
| `network_interface`, `ip_address` | Interfaces und Adressen; Adressen verweisen auf `subnet` |
| `subnet` | Globale Subnetz-Liste, beim Scan automatisch angelegt; Name/VLAN per `PATCH` pflegbar |
| `port` | Offene Ports; bei Containern inkl. Mapping auf den Host (`published_address:published_port`) |
| `scan` | Ein Eintrag pro empfangenem Report (Dauer, Fehler, Anzahl Änderungen) |
| `change_event` | **Historie**: `added` / `changed` / `removed` pro Element mit Zeitstempel |
| `app_user`, `user_session` | Benutzer (lokal/Entra, Rolle) und Browser-Sitzungen |
| `enrollment_token`, `enrollment_host` | Install-Tokens aus „Host hinzufügen“ und welche Hosts sie verwendet haben |
| `vuln_record`, `vuln_affected`, `vuln_record_cve` | OSV-Datensätze: betroffene Pakete und Versionsbereiche pro Release, zugehörige CVEs |
| `cve` | Pro CVE: Beschreibung, CVSS, aktiv ausgenutzt (KEV) |
| `vuln_finding` | Aktueller Stand: Host + CVE + Paket, installierte und behebende Version |
| `feed_state` | Stand der Datenquellen (letzte Aktualisierung, geladene Releases, Fehler) |
| `job`, `job_schedule`, `worker` | Job-Queue, wiederkehrende Jobs, aktive Worker |
| `network_scan_config` | Netzwerkscan pro Host: aktiv, Netze, Ports, Ergebnis des letzten Laufs |
| `discovered_device` | Gefundene Geräte pro Subnetz: IP, MAC, DNS-Name, offene Ports, Name/ausgeblendet |
| `update_webhook`, `maintenance_window` | Webhooks (Templates, verschlüsselte Geheimnisse, Variablen) und Wartungsfenster |
| `update_policy` | Pro Host/Container: Modus, Webhook + Variablenwerte, Fenster, Schwelle |
| `remediation`, `remediation_item`, `remediation_event` | Update-Läufe: Status, Lücken mit Ergebnis, Protokoll |
| `app_setting` | Einstellungen aus dem Webinterface (Benachrichtigungen) |

### Historie

Die Tabellen für den aktuellen Stand enthalten immer genau das, was der letzte Scan gemeldet hat.
Jede Abweichung zum vorherigen Stand wird als Zeile in `change_event` geschrieben. Ein Wert gilt ab
`recorded_at` bis zum nächsten Eintrag mit demselben `entity_key`, z. B. `dpkg:openssl:amd64`.
Ein Scan ohne Änderungen schreibt nur eine Zeile in `scan`.

```
GET /api/v1/hosts/1/history?entity_key=dpkg:openssl:amd64
GET /api/v1/hosts/1/history/state?entity_type=package&entity_key=dpkg:openssl:amd64&at=2026-03-01T00:00:00
```

Besonderheiten:
- Container werden über **Runtime + Name** zugeordnet. Wird ein Container neu erstellt (neue ID,
  neues Image), bleibt seine Historie erhalten, und der Image-Wechsel erscheint als `changed`.
  Verschwundene Container werden auf `is_active=false` gesetzt, nicht gelöscht.
- Ein Bereich, den der Agent nicht erfassen konnte (fehlt im Report oder steht in `errors`), wird
  nicht abgeglichen. Ein kaputter Kollektor löscht also keine Daten. Container eines Runtimes, das
  nicht abgefragt werden konnte (`errors["containers:podman"]`), bleiben ebenfalls erhalten.
- `updates.pending_count` und `updates.security_pending_count` werden aktualisiert, aber nicht in die
  Historie geschrieben, weil sie sich fast täglich ändern.

## API (Auswahl)

Alle Endpunkte außer `/api/v1/agent/*`, `/api/v1/auth/*` und `/health` erwarten eine Anmeldung: das
Sitzungs-Cookie des Webinterfaces oder `Authorization: Bearer <ADMIN_TOKEN>`. Schreibende Anfragen mit
Cookie brauchen zusätzlich den Header `X-Requested-With: lighthouse` (CSRF-Schutz).

| Endpunkt | Zweck |
|---|---|
| `GET /api/v1/hosts` | Hosts/Container, Filter `kind`, `os_id`, `parent_id`, `q`, `include_inactive` |
| `GET /api/v1/hosts/{id}` | Details inkl. Container und Anzahlen |
| `GET /api/v1/hosts/{id}/{packages,services,cronjobs,settings,interfaces,addresses,ports}` | Aktueller Stand |
| `GET /api/v1/hosts/{id}/history`, `/history/state`, `/scans` | Historie |
| `GET /api/v1/packages?name=openssl` / `?source_name=openssl` | Wo ist welche Version installiert |
| `GET /api/v1/packages?source_name=openssl&version=<3.0.15` | Versionsbereiche (siehe unten) |
| `GET /api/v1/packages/versions?name=openssl` | Versionsverteilung |
| `GET /api/v1/services?name=nginx`, `GET /api/v1/ports?port=443` | Wo läuft welcher Dienst |
| `GET /api/v1/subnets`, `PATCH /api/v1/subnets/{id}`, `GET /api/v1/subnets/{id}/hosts` | Subnetze |
| `POST /api/v1/hosts/{id}/revoke-token`, `DELETE /api/v1/hosts/{id}` | Verwaltung (Admin) |
| `POST /api/v1/auth/login`, `/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/password` | Anmeldung |
| `GET/POST /api/v1/users`, `PATCH/DELETE /api/v1/users/{id}`, `DELETE /api/v1/users/{id}/sessions` | Benutzer (Admin) |
| `POST /api/v1/enrollment-tokens`, `GET`/`DELETE /api/v1/enrollment-tokens/{id}` | Install-Tokens und Registrierungsstatus (Admin) |
| `GET /api/v1/agent/install.sh`, `GET /api/v1/agent/lighthouse_agent.py` | Installer und Agent (öffentlich, ohne Geheimnisse) |
| `GET /api/v1/vulns?severity=critical,high&fixable=true&kev=true` | CVEs gruppiert, sortiert nach aktiv ausgenutzt, Schwere, Anzahl Hosts |
| `GET /api/v1/vulns/summary`, `/vulns/hosts`, `/vulns/{CVE-ID}` | Kennzahlen, Treffer pro Host, Details einer CVE |
| `GET /api/v1/hosts/{id}/vulns` | Treffer eines Hosts |
| `GET /api/v1/vulns-feeds`, `POST /api/v1/vulns-feeds/sync` | Datenquellen und Worker; Aktualisierung starten (Admin) |
| `GET /api/v1/jobs`, `/jobs/status`, `POST /api/v1/jobs/{id}/retry` | Job-Queue (Admin) |
| `GET`/`PUT /api/v1/hosts/{id}/network-scan` | Netzwerkscan eines Hosts: Einstellungen (PUT: Admin) und letztes Ergebnis |
| `GET /api/v1/devices?unknown_only=true`, `PATCH`/`DELETE /api/v1/devices/{id}` | Gefundene Geräte; benennen/ausblenden (Admin) |
| `GET /api/v1/agent/config`, `GET /api/v1/agent/poll` | Einstellungen für den Agent; will Lighthouse einen Scan? (Host-Token) |
| `GET`/`POST`/`PUT`/`DELETE /api/v1/update-webhooks`, `POST …/{id}/preview`, `…/{id}/test` | Webhooks (schreibend: Admin) |
| `GET`/`POST`/`PUT`/`DELETE /api/v1/maintenance-windows` | Wartungsfenster mit den nächsten Terminen |
| `GET`/`PUT /api/v1/hosts/{id}/update-policy` | Update-Richtlinie eines Hosts/Containers, laufende und letzte Läufe |
| `POST /api/v1/hosts/{id}/remediations` (`{"when": "now"\|"window", "cves": […]}`), `POST …/request-scan` | Update manuell planen/auslösen, Scan anfordern (Admin) |
| `GET /api/v1/remediations?status=open\|approval\|failed`, `GET /api/v1/remediations/{id}` | Update-Läufe mit Lücken und Protokoll |
| `POST /api/v1/remediations/{id}/approve`, `/cancel`, `/retry` | Freigeben, abbrechen, erneut versuchen (Admin) |
| `POST /api/v1/remediations/{id}/callback` | Rückmeldung der Pipeline (`Bearer lhr_…` aus dem Webhook) |
| `GET`/`PUT /api/v1/notifications`, `POST …/test` | Empfänger und Schwelle der Mails, Testmail (Admin) |

### Versionsbereiche

`version` und `source_version` bei `GET /api/v1/packages` akzeptieren eine exakte Version oder
Bedingungen mit `<`, `<=`, `>`, `>=`, `=`, `!=`, mehrere durch Komma getrennt (alle müssen zutreffen):

```bash
curl -G -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/packages \
     --data-urlencode "name=nginx" --data-urlencode "version=>=1.24,<1.26.3"
```

- Verglichen wird nach den Regeln des jeweiligen Paketmanagers (dpkg, rpm, pacman, apk), z. B.
  `3.0.15-1~deb12u1` < `3.0.15-1` oder `1.0_rc1` < `1.0` (apk). Die Implementierung
  ([versions.py](server/lighthouse/services/versions.py)) wurde mit rund 50.000 Versionspaaren gegen
  `dpkg --compare-versions`, `rpm.labelCompare`, `vercmp` und `apk version -t` geprüft.
- Epoch und Debian-Revision/RPM-Release werden nur verglichen, wenn die Bedingung sie enthält:
  `<3.13.0` findet auch `1:3.2.2-9.el10`, und `<=3.0.15` findet `3.0.15-1~deb12u1`.
- Ergebnisse sind nach Paket und Version sortiert.
- `--data-urlencode` verwenden: Ein `+` in Versionen (`+deb12u1`) würde sonst als Leerzeichen ankommen.

## Tests

```bash
uv run pytest
# gegen MariaDB (eigene, leere Test-Datenbank: die Tests löschen alle Tabellen!)
LIGHTHOUSE_TEST_DATABASE_URL="mysql+pymysql://…/lighthouse_test?charset=utf8mb4" uv run pytest
```

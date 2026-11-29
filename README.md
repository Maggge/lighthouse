# Lighthouse

Inventar für Linux-Server und -Clients: Betriebssystem, Kernel, installierte Pakete, systemd-Units,
Cronjobs, Einstellungen (Autoupdate, SSH, SELinux …), IP-Adressen und Subnetze, offene Ports sowie
Docker-/Podman-Container. Alle Änderungen landen in einer Historie. Das Inventar ist die Grundlage für
ein Dashboard und einen CVE-Tracker.

- **Server:** FastAPI + SQLModel, SQLite (Standard) oder MariaDB, Migrationen mit Alembic
- **Agent:** ein Python-Skript ohne Abhängigkeiten (Python ≥ 3.6), läuft täglich als systemd-OneShot

## Server

```bash
uv sync --all-extras                 # inkl. pymysql für MariaDB
cp .env.example .env                 # Enrollment-Key und Admin-Token setzen!
uv run alembic upgrade head
uv run uvicorn lighthouse.main:app --host 0.0.0.0 --port 8000
```

Webinterface: `http://localhost:8000/`, API-Doku: `http://localhost:8000/docs`

Konfiguration über Umgebungsvariablen oder `.env`:

| Variable | Bedeutung |
|---|---|
| `LIGHTHOUSE_DATABASE_URL` | `sqlite:///./lighthouse.db` oder `mysql+pymysql://user:pw@host/lighthouse?charset=utf8mb4` |
| `LIGHTHOUSE_ENROLLMENT_KEY` | Gemeinsamer Schlüssel, mit dem sich Agents einmalig registrieren |
| `LIGHTHOUSE_ADMIN_TOKEN` | Bearer-Token für die Lese-/Admin-API und die Anmeldung im Webinterface |

**MariaDB:** Die Datenbank leer anlegen (`CREATE DATABASE lighthouse`), dann `alembic upgrade head`.
Die Tabellen werden mit `utf8mb4_bin` erzeugt. Eindeutige Schlüssel unterscheiden damit Groß- und
Kleinschreibung, wie in SQLite.

**Schema ändern:** Modell in `server/lighthouse/models/` anpassen, dann
`uv run alembic revision --autogenerate -m "…"` ausführen, die erzeugte Migration prüfen und
`uv run alembic upgrade head` ausführen.

## Webinterface

`http://localhost:8000/` (leitet auf `/ui/` weiter). Anmeldung mit dem Admin-Token. Das Token bleibt im
Browser gespeichert (localStorage), bis man sich abmeldet.

- **Nodemap:** Subnetze, Hosts und Container als Graph. Ein Klick auf einen Knoten zeigt Details,
  ein Doppelklick öffnet die Host-Seite. Docker-, Podman- und libvirt-Netze (`docker0`, `br-…`,
  `podman…`, `virbr…`) haben auf jedem Host dieselben Adressen und werden deshalb pro Host als lokales
  Netz (gestrichelt) gezeichnet, statt alle Docker-Hosts miteinander zu verbinden.
- **Suche** (Taste `/`): Hosts, Container, Images, Betriebssysteme, Pakete, Dienste, IP-Adressen und
  Ports. `openssl <3.0.15` springt direkt zur Paketsuche mit Versionsbereich.
- **Pakete:** Installationen eines Pakets über alle Systeme mit Versionsverteilung.
- **Hosts:** Liste mit Filtern (Typ, OS, Name/Image) und Detailseite mit Paketen, Diensten, Ports,
  Adressen, Interfaces, Cronjobs, Einstellungen, Historie und Scans.

Das Interface ist ohne Build-Schritt gebaut: Vue 3 und Cytoscape.js liegen unter
`server/lighthouse/web/vendor/` und werden vom Server mit ausgeliefert, es braucht also weder Node.js
noch Internetzugang. Die Seiten liegen in `server/lighthouse/web/js/views/`.

## Agent

```bash
sudo agent/install.sh https://lighthouse.example.org <ENROLLMENT_KEY>
sudo systemctl start lighthouse-agent        # sofort scannen
journalctl -u lighthouse-agent -n 20
```

Ohne Installation testen:

```bash
python3 agent/lighthouse_agent.py --dry-run -c /dev/null     # Report nur als JSON ausgeben
python3 agent/lighthouse_agent.py -c ./agent.conf             # eigene Config mit server_url, enrollment_key, token_file
```

Ablauf:

1. Beim ersten Lauf registriert sich der Agent mit `enrollment_key` und `/etc/machine-id`.
   Er erhält ein Token pro Host und speichert es in `/var/lib/lighthouse/token` (Rechte 0600).
2. Danach sendet er bei jedem Scan den kompletten Report (gzip) an `POST /api/v1/agent/scan`.
3. Wird das Token gesperrt (`POST /api/v1/hosts/{id}/revoke-token`), schlägt der Scan mit 401 fehl.
   `lighthouse_agent.py --reregister` holt danach ein neues Token.

Der Agent muss als **root** laufen, sonst fehlen u. a. Prozessnamen bei Ports, `sshd -T` sowie die
Pakete in Containern (die Root-Dateisysteme werden über `/proc/<pid>/root` gelesen).

Unterstützt: dpkg (Debian/Ubuntu), rpm (RHEL/Rocky/Alma/Fedora), pacman (Arch), apk (Alpine).
Paketmanager in Containern werden unabhängig vom Host erkannt.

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

Alle Endpunkte außer `/api/v1/agent/*` und `/health` erwarten `Authorization: Bearer <ADMIN_TOKEN>`.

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
| `POST /api/v1/hosts/{id}/revoke-token`, `DELETE /api/v1/hosts/{id}` | Verwaltung |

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

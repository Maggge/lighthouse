# Lighthouse

Inventar für Linux-Server und -Clients: Betriebssystem, Kernel, installierte Pakete, systemd-Units,
Cronjobs, Einstellungen (Autoupdate, SSH, SELinux …), IP-Adressen und Subnetze, offene Ports sowie
Docker-/Podman-Container. Alle Änderungen landen in einer Historie. Ein CVE-Tracker gleicht die Pakete
mit den Sicherheitsdaten der Distributionen ab.

- **Server:** FastAPI + SQLModel, SQLite (Standard) oder MariaDB, Migrationen mit Alembic
- **Agent:** ein Python-Skript ohne Abhängigkeiten (Python ≥ 3.6), läuft täglich als systemd-OneShot
- **Worker:** Hintergrundprozess für CVE-Daten und Abgleich (später auch Mails), beliebig oft startbar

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

Konfiguration über Umgebungsvariablen oder `.env`:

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
- **Suche** (Taste `/`): Hosts, Container, Images, Betriebssysteme, Pakete, Dienste, IP-Adressen und
  Ports. `openssl <3.0.15` springt direkt zur Paketsuche mit Versionsbereich.
- **Pakete:** Installationen eines Pakets über alle Systeme mit Versionsverteilung.
- **Hosts:** Liste mit Filtern (Typ, OS, Name/Image) und Detailseite mit Paketen, Diensten, Ports,
  Adressen, Interfaces, Cronjobs, Einstellungen, Historie und Scans. Admins können dort das Agent-Token
  sperren oder den Host löschen.
- **Host hinzufügen** (Hosts-Seite, nur Admins): Installationsbefehl kopieren, Registrierung live
  verfolgen, siehe [Agent](#agent).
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
abgleichen, später auch Mail-Benachrichtigungen. Die Aufgaben (Jobs) liegen in einer Tabelle der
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

## Agent

Im Webinterface unter *Hosts → Host hinzufügen* den Befehl kopieren und auf dem neuen Host ausführen:

```bash
curl -fsSL https://lighthouse.example.org/api/v1/agent/install.sh | sudo sh -s -- lhe_…
```

- **Was der Befehl macht:** Er installiert den Agent nach `/usr/local/lib/lighthouse`, legt
  `/etc/lighthouse/agent.conf` an und richtet einen täglichen systemd-Timer ein (ohne systemd:
  `/etc/cron.daily` bzw. `/etc/periodic/daily` auf Alpine). Danach registriert sich der Host und
  startet den ersten Scan.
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
| `app_user`, `user_session` | Benutzer (lokal/Entra, Rolle) und Browser-Sitzungen |
| `enrollment_token`, `enrollment_host` | Install-Tokens aus „Host hinzufügen“ und welche Hosts sie verwendet haben |
| `vuln_record`, `vuln_affected`, `vuln_record_cve` | OSV-Datensätze: betroffene Pakete und Versionsbereiche pro Release, zugehörige CVEs |
| `cve` | Pro CVE: Beschreibung, CVSS, aktiv ausgenutzt (KEV) |
| `vuln_finding` | Aktueller Stand: Host + CVE + Paket, installierte und behebende Version |
| `feed_state` | Stand der Datenquellen (letzte Aktualisierung, geladene Releases, Fehler) |
| `job`, `job_schedule`, `worker` | Job-Queue, wiederkehrende Jobs, aktive Worker |
| `network_scan_config` | Netzwerkscan pro Host: aktiv, Netze, Ports, Ergebnis des letzten Laufs |
| `discovered_device` | Gefundene Geräte pro Subnetz: IP, MAC, DNS-Name, offene Ports, Name/ausgeblendet |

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
| `GET /api/v1/agent/config` | Einstellungen für den Agent (Host-Token) |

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

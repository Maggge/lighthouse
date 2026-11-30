// Detail page of one host or container: facts, containers and inventory tabs.

import { api, isAdmin, send } from "../api.js";
import { go, href, route } from "../router.js";
import NetworkScanCard from "./network-scan-card.js";
import UpdatePolicyCard from "./update-policy-card.js";
import {
  ago, findingPackage, fmtDate, fmtNumber, fmtWhen, hostTitle, KevBadge, KindBadge, OsBadge, Pager, RUN_STATUS, SEVERITY_ORDER,
  SeverityBadge, severityLabel, stateClass,
} from "../util.js";

const TABS = [
  {
    key: "vulns", label: "Schwachstellen", path: "vulns", filter: "name", pageSize: 200,
    columns: [
      { key: "severity", label: "Schwere", severity: true },
      { key: "cve_id", label: "CVE", cve: true },
      { key: "package", label: "Paket", pkg: true },
      {
        key: "versions", label: "Installiert → Update", cls: "mono small",
        value: (r) => {
          const installed = findingPackage(r).installed;
          return r.fixed_version ? `${installed} → ${r.fixed_version}` : `${installed} · noch kein Fix`;
        },
      },
      { key: "remediation", label: "Update", run: true },
      {
        key: "summary", label: "Beschreibung", cls: "muted small desc",
        value: (r) => (r.summary && r.summary.length > 140 ? `${r.summary.slice(0, 140)}…` : r.summary),
      },
      { key: "first_seen", label: "Seit", cls: "nowrap muted", value: (r) => ago(r.first_seen) },
    ],
  },
  {
    key: "packages", label: "Pakete", path: "packages", filter: "name", pageSize: 200,
    columns: [
      { key: "name", label: "Paket", cls: "mono" },
      { key: "version", label: "Version", cls: "mono" },
      { key: "arch", label: "Arch", cls: "mono muted" },
      { key: "manager", label: "Manager", cls: "muted" },
      { key: "source", label: "Quellpaket", cls: "mono small", value: (r) => [r.source_name, r.source_version !== r.version ? r.source_version : ""].filter(Boolean).join(" ") },
      { key: "installed_at", label: "Installiert", cls: "nowrap muted", value: (r) => (r.installed_at ? fmtDate(r.installed_at) : "") },
    ],
  },
  {
    key: "services", label: "Dienste", path: "services", filter: "name", pageSize: 200,
    columns: [
      { key: "name", label: "Unit", cls: "mono" },
      { key: "active_state", label: "Zustand", badge: true, value: (r) => r.active_state, sub: (r) => r.sub_state },
      { key: "unit_file_state", label: "Autostart" },
      { key: "package_name", label: "Paket", cls: "mono small" },
      { key: "description", label: "Beschreibung", cls: "muted" },
    ],
  },
  {
    key: "ports", label: "Ports", path: "ports", pageSize: 200,
    columns: [
      { key: "protocol", label: "Proto", cls: "mono" },
      { key: "bind_address", label: "Adresse", cls: "mono" },
      { key: "port", label: "Port", cls: "mono num" },
      { key: "process_name", label: "Prozess", cls: "mono" },
      { key: "service_name", label: "Unit", cls: "mono small" },
      { key: "published", label: "Veröffentlicht", cls: "mono", value: (r) => (r.published_port ? `${r.published_address || "*"}:${r.published_port}` : "") },
    ],
  },
  {
    key: "addresses", label: "IP-Adressen", path: "addresses", pageSize: 200,
    columns: [
      { key: "address", label: "Adresse", cls: "mono", value: (r) => `${r.address}/${r.prefix_len}` },
      { key: "interface_name", label: "Interface", cls: "mono" },
      { key: "family", label: "Familie", value: (r) => `IPv${r.family}` },
      { key: "scope", label: "Scope", cls: "muted" },
    ],
  },
  {
    key: "interfaces", label: "Interfaces", path: "interfaces", pageSize: 200,
    columns: [
      { key: "name", label: "Name", cls: "mono" },
      { key: "kind", label: "Art" },
      { key: "state", label: "Status", badge: true },
      { key: "mac", label: "MAC", cls: "mono" },
      { key: "mtu", label: "MTU", cls: "num" },
    ],
  },
  {
    key: "cronjobs", label: "Cronjobs", path: "cronjobs", pageSize: 200,
    columns: [
      { key: "schedule", label: "Zeitplan", cls: "mono nowrap" },
      { key: "user", label: "Benutzer", cls: "mono" },
      { key: "command", label: "Befehl", cls: "mono wrap" },
      { key: "source", label: "Quelle", cls: "mono small muted" },
    ],
  },
  {
    key: "settings", label: "Einstellungen", path: "settings", filter: "name", pageSize: 500,
    columns: [
      { key: "key", label: "Schlüssel", cls: "mono" },
      { key: "value", label: "Wert", cls: "mono wrap" },
    ],
  },
  {
    key: "history", label: "Historie", path: "history", filter: "q", pageSize: 200,
    columns: [
      { key: "recorded_at", label: "Zeitpunkt", cls: "nowrap", value: (r) => fmtDate(r.recorded_at) },
      { key: "entity_type", label: "Bereich", cls: "muted" },
      { key: "action", label: "Aktion", action: true },
      { key: "entity_key", label: "Element", cls: "mono" },
      { key: "change", label: "Änderung", cls: "mono small wrap", value: (r) => [r.old_value, r.new_value].filter((v) => v !== null && v !== undefined).map(readable).join("  →  ") },
    ],
  },
  {
    key: "scans", label: "Scans", path: "scans", pageSize: 50,
    columns: [
      { key: "received_at", label: "Empfangen", cls: "nowrap", value: (r) => fmtDate(r.received_at) },
      { key: "agent_version", label: "Agent", cls: "mono" },
      { key: "duration_ms", label: "Dauer", cls: "num", value: (r) => (r.duration_ms ? `${(r.duration_ms / 1000).toFixed(1)} s` : "") },
      { key: "change_count", label: "Änderungen", cls: "num" },
      { key: "status", label: "Status", badge: true },
      { key: "errors", label: "Fehler", cls: "small wrap muted", value: (r) => formatErrors(r.errors) },
    ],
  },
];

const ACTION_LABEL = { added: "hinzugefügt", removed: "entfernt", changed: "geändert" };

// history values of multi-field entities are JSON objects: show "key=value" without empty fields
function readable(value) {
  if (typeof value !== "string" || !value.startsWith("{")) return value;
  try {
    return Object.entries(JSON.parse(value))
      .filter(([, v]) => v !== null && v !== "")
      .map(([k, v]) => `${k}=${v}`)
      .join(" ") || "–";
  } catch {
    return value;
  }
}

function formatErrors(errors) {
  if (!errors) return "";
  try {
    return Object.entries(JSON.parse(errors)).map(([k, v]) => `${k}: ${v}`).join("\n");
  } catch {
    return errors;
  }
}

const InventoryTab = {
  components: { Pager, SeverityBadge, KevBadge },
  props: { hostId: Number, tab: Object },
  template: `
    <div>
      <div class="tab-tools" v-if="tab.filter">
        <input type="search" v-model="filter" :placeholder="tab.filter === 'q' ? 'Element filtern, z. B. openssl' : 'Filtern …'" style="min-width:260px">
        <select v-if="tab.key === 'history'" v-model="entityType">
          <option value="">alle Bereiche</option>
          <option v-for="t in entityTypes" :key="t" :value="t">{{ t }}</option>
        </select>
        <select v-if="tab.key === 'vulns'" v-model="fixable">
          <option value="">alle</option>
          <option value="true">Update verfügbar</option>
          <option value="false">noch kein Fix</option>
        </select>
      </div>
      <div v-if="error" class="error" style="margin:12px">{{ error }}</div>
      <div v-if="loading && !rows.length" class="loading">Lade …</div>
      <div v-else-if="!rows.length" class="empty">Keine Einträge.</div>
      <div v-else class="table-wrap">
        <table>
          <thead><tr><th v-for="c in tab.columns" :key="c.key" :class="{num: (c.cls || '').includes('num')}">{{ c.label }}</th></tr></thead>
          <tbody>
            <tr v-for="(r, i) in rows" :key="r.id || i">
              <td v-for="c in tab.columns" :key="c.key" :class="c.cls">
                <SeverityBadge v-if="c.severity" :severity="r.severity" :score="r.cvss_score" />
                <template v-else-if="c.cve"><a :href="cveHref(r.cve_id)" class="mono nowrap">{{ r.cve_id }}</a>
                  <KevBadge v-if="r.kev" style="margin-left:6px" /></template>
                <template v-else-if="c.pkg"><span class="mono" :title="findingPackage(r).allNames">{{ findingPackage(r).names }}</span>
                  <div v-if="findingPackage(r).source" class="muted small">Quellpaket {{ findingPackage(r).source }}</div></template>
                <template v-else-if="c.badge"><span class="badge" :class="stateClass(value(c, r))" v-if="value(c, r)">{{ value(c, r) }}</span>
                  <span v-if="c.sub && c.sub(r)" class="muted small"> {{ c.sub(r) }}</span></template>
                <span v-else-if="c.action" :class="'action-' + r.action">{{ actionLabel(r.action) }}</span>
                <template v-else-if="c.run"><a v-if="r.remediation" :href="runHref(r.remediation.id)" class="badge nowrap"
                  :class="runStatus(r.remediation.status).cls">{{ runText(r.remediation) }}</a></template>
                <template v-else>{{ value(c, r) }}</template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pager :offset="offset" :limit="tab.pageSize" :count="rows.length" :total="total" @page="page" />
    </div>`,
  data() {
    return {
      rows: [], total: null, offset: 0, filter: "", entityType: "", fixable: "", loading: false, error: null,
      entityTypes: ["host", "container", "package", "service", "cronjob", "setting", "interface", "address", "port",
        "vulnerability"],
    };
  },
  watch: {
    filter() { clearTimeout(this.timer); this.timer = setTimeout(() => this.page(0), 250); },
    entityType() { this.page(0); },
    fixable() { this.page(0); },
  },
  created() { this.load(); },
  methods: {
    stateClass,
    value(c, r) {
      const v = c.value ? c.value(r) : r[c.key];
      return v === null || v === undefined ? "" : v;
    },
    actionLabel(a) { return ACTION_LABEL[a] || a; },
    cveHref(id) { return href(`/vulns/${id}`); },
    runHref(id) { return href(`/updates/${id}`); },
    runStatus(status) { return RUN_STATUS[status] || { label: status, cls: "" }; },
    runText(run) {
      if (run.status === "scheduled" || run.status === "pending_approval") {
        const when = fmtWhen(run.planned_for);
        return run.status === "pending_approval" ? `Freigabe nötig · ${when}` : `geplant ${when}`;
      }
      return this.runStatus(run.status).label;
    },
    findingPackage,
    page(offset) { this.offset = offset; this.load(); },
    async load() {
      this.loading = true;
      this.error = null;
      const params = { limit: this.tab.pageSize };
      if (this.tab.key !== "scans") params.offset = this.offset;
      if (this.tab.filter && this.filter.trim()) params[this.tab.filter] = this.filter.trim();
      if (this.tab.key === "history" && this.entityType) params.entity_type = this.entityType;
      if (this.tab.key === "vulns" && this.fixable) params.fixable = this.fixable;
      try {
        const { data, total } = await api(`/hosts/${this.hostId}/${this.tab.path}`, params, { withTotal: true });
        this.rows = data;
        this.total = total;
      } catch (e) {
        this.error = e.message;
        this.rows = [];
      } finally {
        this.loading = false;
      }
    },
  },
};

export default {
  components: { OsBadge, KindBadge, InventoryTab, SeverityBadge, NetworkScanCard, UpdatePolicyCard },
  template: `
    <div class="page">
      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="!host && !error" class="loading">Lade …</div>
      <template v-if="host">
        <div class="host-head" style="margin-bottom:16px">
          <div>
            <div class="muted small" v-if="parent">
              <a :href="hostHref(parent.id)">{{ parent.hostname }}</a> ›
            </div>
            <h1 style="font-size:22px">{{ title(host) }}</h1>
            <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-top:4px">
              <KindBadge :host="host" />
              <OsBadge :os="host" />
              <span v-if="!host.is_active" class="badge danger">entfernt</span>
              <span v-else-if="host.kind === 'container'" class="badge" :class="stateClass(host.container_state)">{{ host.container_state }}</span>
              <span v-if="host.token_revoked" class="badge warn">Token gesperrt</span>
            </div>
            <div class="host-vulns" v-if="vulnSummary.length" style="margin-top:8px">
              <a v-for="v in vulnSummary" :key="v.severity" :href="tabHref('vulns')" @click.prevent="selectTab('vulns')"
                 class="host-vuln-chip" :title="v.count + ' CVE-Treffer: ' + v.label">
                <SeverityBadge :severity="v.severity" /> <b>{{ fmt(v.count) }}</b>
              </a>
            </div>
          </div>
          <div class="head-actions">
            <template v-if="admin && host.kind === 'host'">
              <button v-if="!host.token_revoked" @click="revokeToken" :disabled="busy"
                      title="Der Agent kann danach nicht mehr senden, bis er sich neu registriert (Installationsbefehl erneut ausführen)">Agent-Token sperren</button>
              <button class="danger" @click="deleteHost" :disabled="busy">Host löschen</button>
            </template>
            <a class="btn" href="#/map">← Nodemap</a>
          </div>
        </div>
        <div v-if="notice" class="notice">{{ notice }}</div>

        <div class="facts" style="margin-bottom:16px">
          <div class="card card-body">
            <h3>System</h3>
            <dl class="kv">
              <dt>Hostname</dt><dd>{{ host.hostname || '–' }}</dd>
              <dt v-if="host.fqdn && host.fqdn !== host.hostname">FQDN</dt><dd v-if="host.fqdn && host.fqdn !== host.hostname">{{ host.fqdn }}</dd>
              <dt>Betriebssystem</dt><dd>{{ host.os_pretty_name || '–' }}</dd>
              <dt v-if="host.os_codename">Codename</dt><dd v-if="host.os_codename">{{ host.os_codename }}</dd>
              <template v-if="host.kind !== 'container' || host.kernel_release">
                <dt>Kernel</dt><dd class="mono">{{ host.kernel_release || '–' }}</dd>
              </template>
              <template v-if="host.kind !== 'container' || host.architecture">
                <dt>Architektur</dt><dd class="mono">{{ host.architecture || '–' }}</dd>
              </template>
              <dt v-if="host.virtualization">Virtualisierung</dt><dd v-if="host.virtualization">{{ host.virtualization }}</dd>
            </dl>
          </div>
          <div class="card card-body" v-if="host.kind === 'container'">
            <h3>Container</h3>
            <dl class="kv">
              <dt>Runtime</dt><dd>{{ host.container_runtime }}{{ host.rootless ? ' (rootless)' : '' }}</dd>
              <dt>Image</dt><dd class="mono">{{ host.image || '–' }}</dd>
              <dt>Image-ID</dt><dd class="mono small">{{ short(host.image_id) }}</dd>
              <dt>Container-ID</dt><dd class="mono small">{{ short(host.container_id) }}</dd>
            </dl>
          </div>
          <div class="card card-body">
            <h3>Erfassung</h3>
            <dl class="kv">
              <dt>Zuletzt gesehen</dt><dd :title="fmtDate(host.last_seen)">{{ ago(host.last_seen) }}</dd>
              <dt>Erstmals gesehen</dt><dd>{{ fmtDate(host.first_seen) }}</dd>
              <dt v-if="host.boot_time">Boot</dt><dd v-if="host.boot_time">{{ fmtDate(host.boot_time) }}</dd>
              <dt v-if="host.machine_id">Machine-ID</dt><dd v-if="host.machine_id" class="mono small">{{ host.machine_id }}</dd>
            </dl>
          </div>
        </div>

        <UpdatePolicyCard v-if="host.is_active" :host-id="host.id" :kind="host.kind" @changed="tabVersion++" />
        <NetworkScanCard v-if="host.kind === 'host'" :host-id="host.id" />

        <div class="card card-body" style="margin-bottom:16px" v-if="host.containers && host.containers.length">
          <h3>Container ({{ activeContainers.length }} aktiv<span v-if="host.containers.length > activeContainers.length">, {{ host.containers.length - activeContainers.length }} entfernt</span>)</h3>
          <div class="containers">
            <a v-for="c in host.containers" :key="c.id" class="container-card" :href="hostHref(c.id)" :style="c.is_active ? '' : 'opacity:.55'">
              <div style="display:flex; justify-content:space-between; gap:8px">
                <strong>{{ c.container_name }}</strong>
                <span class="badge" :class="c.is_active ? stateClass(c.container_state) : 'danger'">{{ c.is_active ? c.container_state : 'entfernt' }}</span>
              </div>
              <span class="mono small muted" style="overflow-wrap:anywhere">{{ c.image }}</span>
              <OsBadge :os="c" short />
            </a>
          </div>
        </div>

        <div class="card">
          <div class="tabs" role="tablist">
            <button v-for="t in tabs" :key="t.key" :class="{active: t.key === activeTab}" @click="selectTab(t.key)" role="tab">
              {{ t.label }}<span class="count" v-if="count(t) !== null">{{ fmt(count(t)) }}</span>
            </button>
          </div>
          <InventoryTab :key="activeTab + tabVersion" :host-id="host.id" :tab="currentTab" />
        </div>
      </template>
    </div>`,
  data() {
    return { host: null, parent: null, error: null, notice: null, busy: false, tabs: TABS, tabVersion: 0 };
  },
  computed: {
    activeTab() {
      if (TABS.some((t) => t.key === route.query.tab)) return route.query.tab;
      return this.host?.counts?.vulns ? "vulns" : "packages";
    },
    vulnSummary() {
      const v = this.host?.vulns || {};
      return SEVERITY_ORDER.filter((s) => v[s]).map((s) => ({ severity: s, count: v[s], label: severityLabel(s) }));
    },
    currentTab() { return TABS.find((t) => t.key === this.activeTab); },
    activeContainers() { return (this.host?.containers || []).filter((c) => c.is_active); },
    admin() { return isAdmin(); },
  },
  async created() {
    try {
      this.host = await api(`/hosts/${route.params.id}`);
      if (this.host.parent_id) this.parent = await api(`/hosts/${this.host.parent_id}`).catch(() => null);
      document.title = `${hostTitle(this.host)} · Lighthouse`;
    } catch (e) {
      this.error = e.status === 404 ? "Host nicht gefunden." : e.message;
    }
  },
  unmounted() { document.title = "Lighthouse"; },
  methods: {
    ago, fmtDate, stateClass,
    fmt: fmtNumber,
    title: hostTitle,
    hostHref(id) { return href(`/hosts/${id}`); },
    tabHref(key) { return href(`/hosts/${this.host.id}`, { tab: key }); },
    short(id) { return id ? id.replace(/^sha256:/, "").slice(0, 12) : "–"; },
    count(t) { return this.host?.counts && t.key in this.host.counts ? this.host.counts[t.key] : null; },
    async revokeToken() {
      if (!confirm(`Agent-Token von ${this.host.hostname} sperren?\n\nDer Agent kann danach keine Scans mehr senden. `
        + "Zum Neu-Registrieren auf dem Host den Befehl aus „Host hinzufügen“ erneut ausführen.")) return;
      this.busy = true;
      this.error = null;
      try {
        const updated = await send("POST", `/hosts/${this.host.id}/revoke-token`);
        this.host = { ...this.host, token_revoked: updated.token_revoked };
        this.notice = "Token gesperrt. Der Host kann sich jetzt mit dem Installationsbefehl neu registrieren.";
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async deleteHost() {
      if (!confirm(`${this.host.hostname} mit allen Containern, Inventar und Historie endgültig löschen?\n\n`
        + "Läuft der Agent dort noch, schlägt sein nächster Scan fehl, bis er neu installiert wird.")) return;
      this.busy = true;
      try {
        await send("DELETE", `/hosts/${this.host.id}`);
        go("/hosts");
      } catch (e) {
        this.error = e.message;
        this.busy = false;
      }
    },
    selectTab(key) {
      // keep the tab in the URL without re-creating the page
      history.replaceState(null, "", href(`/hosts/${this.host.id}`, { tab: key }));
      route.query = { ...route.query, tab: key };
    },
  },
};

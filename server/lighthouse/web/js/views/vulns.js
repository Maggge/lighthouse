// CVE overview: KPIs, filters, CVEs grouped over all hosts, data source and worker status.

import { api, isAdmin, send } from "../api.js";
import { go, href, route } from "../router.js";
import {
  ago, fmtDate, fmtNumber, KevBadge, Pager, plural, SEVERITY_LABEL, SEVERITY_ORDER, SeverityBadge,
} from "../util.js";

const PAGE = 100;
const MAIN_SEVERITIES = ["critical", "high", "medium", "low"];
const SOURCE_LABEL = { kev: "CISA KEV (aktiv ausgenutzt)" };

function sourceLabel(name) {
  return SOURCE_LABEL[name] || name.replace(/^osv:/, "") + " (OSV)";
}

export default {
  components: { SeverityBadge, KevBadge, Pager },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Schwachstellen</h1>
          <div class="muted">Bekannte CVEs in installierten Paketen, abgeglichen mit den Sicherheitsdaten der Distributionen.</div>
        </div>
        <div class="head-actions">
          <span class="muted small" v-if="lastSync">Daten {{ ago(lastSync) }}</span>
          <button v-if="admin" @click="sync" :disabled="busy || syncRunning">{{ syncRunning ? 'Aktualisiere …' : 'Jetzt aktualisieren' }}</button>
        </div>
      </div>

      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="feeds && !feeds.workers.length" class="notice warn">
        <strong>Kein Worker aktiv.</strong> CVE-Daten und der Abgleich nach Scans laufen in einem eigenen Prozess:
        <code>uv run lighthouse-worker</code>. Ohne ihn bleiben die Daten auf dem letzten Stand.
      </div>
      <div v-if="activeJobs.length" class="notice info sync-jobs">
        <div class="row" v-for="j in activeJobs" :key="j.id">
          <span class="spinner" v-if="j.status === 'running'"></span><span class="pulse" v-else></span>
          <span>{{ jobLabel(j) }}<template v-if="j.progress"> · {{ j.progress }}</template></span>
        </div>
        <div class="row" v-if="feeds.pending_matches">{{ plural(feeds.pending_matches, 'Host wartet', 'Hosts warten') }} auf den Abgleich.</div>
      </div>
      <div v-for="j in failedJobs" :key="'f' + j.id" class="error">
        {{ jobLabel(j) }} fehlgeschlagen {{ ago(j.finished_at) }}: {{ lastLine(j.last_error) }}
      </div>
      <div v-if="feeds && !feeds.feeds.length && !activeJobs.length" class="notice info">
        Noch keine CVE-Daten geladen. <template v-if="admin">„Jetzt aktualisieren“ startet den ersten Abgleich
        (Debian ~90 MB, Ubuntu ~850 MB Download, je nach Flotte einige Minuten).</template>
      </div>

      <div class="kpis" v-if="summary">
        <button v-for="s in mainSeverities" :key="s" class="kpi" :class="[s, {active: isOnly(s)}]" @click="toggleSeverity(s)">
          <span class="label">{{ severityLabel[s] }}</span>
          <b>{{ fmt(summary.cves[s]) }}</b>
          <span class="sub">{{ fmt(summary.cves_fixable[s]) }} mit Update</span>
        </button>
        <button class="kpi kev" :class="{active: filters.kev}" @click="setFilter('kev', !filters.kev)">
          <span class="label">Aktiv ausgenutzt</span>
          <b>{{ fmt(summary.kev_cves) }}</b>
          <span class="sub">CISA KEV</span>
        </button>
        <div class="kpi hosts">
          <span class="label">Betroffene Systeme</span>
          <b>{{ fmt(summary.hosts_affected) }}</b>
          <span class="sub">von {{ fmt(summary.hosts_covered) }} geprüften</span>
        </div>
      </div>

      <div class="card card-body toolbar" style="margin-bottom:16px">
        <label class="field" style="flex:1; min-width:200px">
          <span>CVE oder Paket</span>
          <input type="search" v-model="search" placeholder="z. B. CVE-2024-6119 oder openssl">
        </label>
        <div class="field">
          <span>Schwere</span>
          <div class="chip-row">
            <button v-for="s in severityOrder" :key="s" class="chip" :aria-pressed="filters.severity.includes(s)" @click="toggleSeverity(s, true)">{{ severityLabel[s] }}</button>
          </div>
        </div>
        <label class="field">
          <span>Update</span>
          <select :value="filters.fixable" @change="setFilter('fixable', $event.target.value)">
            <option value="">alle</option>
            <option value="true">Update verfügbar</option>
            <option value="false">noch kein Fix</option>
          </select>
        </label>
        <label class="field">
          <span>Systeme</span>
          <select :value="filters.kind" @change="setFilter('kind', $event.target.value)">
            <option value="">Hosts und Container</option>
            <option value="host">nur Hosts</option>
            <option value="container">nur Container</option>
          </select>
        </label>
        <label class="field">
          <span>Betriebssystem</span>
          <select :value="filters.os_id" @change="setFilter('os_id', $event.target.value)">
            <option value="">alle</option>
            <option v-for="o in osIds" :key="o" :value="o">{{ o }}</option>
          </select>
        </label>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div v-if="loading && !rows" class="loading">Lade …</div>
        <div v-else-if="rows && !rows.length" class="empty">
          {{ anyFilter ? 'Keine CVEs für diese Filter.' : (summary && summary.total_cves === 0 && feeds && feeds.feeds.length ? 'Keine bekannten Schwachstellen gefunden.' : 'Keine Daten.') }}
        </div>
        <div v-else-if="rows" class="table-wrap">
          <table>
            <thead><tr><th>Schwere</th><th>CVE</th><th>Pakete</th><th class="num">Systeme</th><th>Update</th><th>Veröffentlicht</th></tr></thead>
            <tbody>
              <tr v-for="r in rows" :key="r.cve_id" class="clickable" @click="open(r.cve_id)">
                <td><SeverityBadge :severity="r.severity" :score="r.cvss_score" /></td>
                <td class="cve-cell">
                  <a :href="cveHref(r.cve_id)" class="mono" @click.stop>{{ r.cve_id }}</a>
                  <KevBadge v-if="r.kev" style="margin-left:6px" />
                  <div class="summary" v-if="r.summary">{{ r.summary }}</div>
                </td>
                <td><div class="pkg-list"><code v-for="p in r.packages.slice(0, 4)" :key="p">{{ p }}</code>
                  <span v-if="r.packages.length > 4" class="muted small">+{{ r.packages.length - 4 }}</span></div></td>
                <td class="num">{{ fmt(r.hosts) }}</td>
                <td>
                  <span v-if="r.fixable === r.findings" class="fix-yes">✓ verfügbar</span>
                  <span v-else-if="r.fixable" class="fix-part">{{ r.fixable }} von {{ r.findings }}</span>
                  <span v-else class="fix-no">noch kein Fix</span>
                </td>
                <td class="nowrap muted">{{ r.published ? fmtDay(r.published) : '–' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <Pager :offset="offset" :limit="pageSize" :count="rows ? rows.length : 0" :total="total" @page="page" />
      </div>

      <div class="grid" style="grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px">
        <div class="card card-body" v-if="summary && summary.uncovered.length">
          <h3>Nicht abgedeckt ({{ summary.uncovered.length }})</h3>
          <p class="muted small" style="margin-top:0">Für diese Betriebssysteme gibt es keine Sicherheitsdaten in OSV
            (z. B. Fedora, Arch, Void). Ihre Pakete werden nicht geprüft.</p>
          <ul class="member-list">
            <li v-for="h in summary.uncovered" :key="h.id">
              <a :href="hostHref(h.id)">{{ h.name }}</a>
              <span v-if="h.kind === 'container'" class="badge">Container</span>
              <span class="muted addr">{{ h.os || '–' }}</span>
            </li>
          </ul>
        </div>
        <div class="card card-body" v-if="feeds">
          <h3>Datenquellen</h3>
          <table class="feed-table" v-if="feeds.feeds.length">
            <tbody>
              <tr v-for="f in feeds.feeds" :key="f.name">
                <td>{{ sourceLabel(f.name) }}<div class="muted small" v-if="f.releases.length">{{ f.releases.join(', ').replace(/\\*/g, '') }}</div></td>
                <td class="num nowrap">{{ fmt(f.record_count) }}</td>
                <td class="nowrap" :title="fmtDate(f.last_sync_at)">
                  <span v-if="f.last_error" class="badge danger" :title="f.last_error">Fehler</span>
                  <span v-else class="muted">{{ ago(f.last_sync_at) }}</span>
                </td>
              </tr>
            </tbody>
          </table>
          <div class="muted small" style="margin-top:8px">
            Automatische Aktualisierung alle {{ feeds.sync_interval_hours }} Std. ·
            {{ plural(feeds.workers.length, 'Worker', 'Worker') }} aktiv
          </div>
        </div>
      </div>
    </div>`,
  data() {
    return {
      summary: null, feeds: null, rows: null, total: null, loading: false, error: null, busy: false,
      search: route.query.q || "", osIds: [], pageSize: PAGE,
      severityOrder: SEVERITY_ORDER, mainSeverities: MAIN_SEVERITIES, severityLabel: SEVERITY_LABEL,
    };
  },
  computed: {
    admin() { return isAdmin(); },
    filters() {
      const q = route.query;
      return {
        severity: (q.severity || "").split(",").filter(Boolean),
        fixable: q.fixable || "", kev: q.kev === "true", kind: q.kind || "", os_id: q.os_id || "", q: q.q || "",
      };
    },
    offset() { return Number(route.query.offset) || 0; },
    anyFilter() { const f = this.filters; return f.severity.length || f.fixable || f.kev || f.kind || f.os_id || f.q; },
    activeJobs() { return (this.feeds?.jobs || []).filter((j) => j.status === "queued" || j.status === "running"); },
    failedJobs() { return (this.feeds?.jobs || []).filter((j) => j.status === "failed").slice(0, 2); },
    syncRunning() { return this.activeJobs.length > 0; },
    lastSync() {
      const times = (this.feeds?.feeds || []).map((f) => f.last_sync_at).filter(Boolean).sort();
      return times.length ? times[times.length - 1] : null;
    },
  },
  watch: {
    "filters.kind"() { this.loadSummary(); },
    search(v) {
      clearTimeout(this.searchTimer);
      this.searchTimer = setTimeout(() => this.setFilter("q", v.trim()), 300);
    },
  },
  created() {
    this.$watch(() => JSON.stringify(route.query), () => this.loadList());
    this.loadAll();
    api("/os").then((list) => { this.osIds = [...new Set(list.map((o) => o.os_id).filter(Boolean))].sort(); }).catch(() => {});
  },
  unmounted() { clearTimeout(this.pollTimer); },
  methods: {
    ago, fmtDate, plural, sourceLabel,
    fmt: fmtNumber,
    fmtDay(v) { return new Date(v).toLocaleDateString("de-AT"); },
    hostHref(id) { return href(`/hosts/${id}`); },
    cveHref(id) { return href(`/vulns/${id}`); },
    open(id) { go(`/vulns/${id}`); },
    lastLine(text) { return (text || "").trim().split("\n").pop(); },
    jobLabel(j) {
      if (j.kind === "cve.sync_ecosystem") return `${j.payload.base || "?"}-Daten laden`;
      if (j.kind === "cve.kev") return "Liste aktiv ausgenutzter CVEs (CISA) laden";
      return "CVE-Aktualisierung";
    },
    query(extra = {}) {
      const f = { ...this.filters, ...extra };
      return {
        severity: f.severity.join(","), fixable: f.fixable, kev: f.kev ? "true" : "", kind: f.kind,
        os_id: f.os_id, q: f.q, offset: extra.offset || "",
      };
    },
    setFilter(key, value) { go("/vulns", this.query({ [key]: value, offset: 0 })); },
    isOnly(s) { return this.filters.severity.length === 1 && this.filters.severity[0] === s; },
    toggleSeverity(s, multi = false) {
      let list = this.filters.severity;
      if (multi) list = list.includes(s) ? list.filter((x) => x !== s) : [...list, s];
      else list = this.isOnly(s) ? [] : [s];
      this.setFilter("severity", SEVERITY_ORDER.filter((x) => list.includes(x)));
    },
    page(offset) { go("/vulns", this.query({ offset })); },
    async loadAll() {
      await Promise.all([this.loadSummary(), this.loadFeeds(), this.loadList()]);
    },
    async loadSummary() {
      try { this.summary = await api("/vulns/summary", { kind: this.filters.kind }); } catch (e) { this.error = e.message; }
    },
    async loadFeeds() {
      clearTimeout(this.pollTimer);
      const wasRunning = this.syncRunning || this.feeds?.pending_matches;
      try {
        this.feeds = await api("/vulns-feeds");
      } catch { /* status is optional */ }
      const running = this.syncRunning || this.feeds?.pending_matches;
      if (wasRunning && !running) {  // a sync just finished: show the new results
        this.loadSummary();
        this.loadList();
      }
      if (running) this.pollTimer = setTimeout(() => this.loadFeeds(), 3000);
    },
    async loadList() {
      if (route.name !== "vulns") return;
      const f = this.filters;
      this.loading = true;
      try {
        const { data, total } = await api("/vulns", {
          severity: f.severity.join(","), fixable: f.fixable, kev: f.kev ? "true" : "", kind: f.kind,
          os_id: f.os_id, q: f.q, offset: this.offset, limit: PAGE,
        }, { withTotal: true });
        this.rows = data;
        this.total = total;
        this.error = null;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    async sync() {
      this.busy = true;
      try {
        await send("POST", "/vulns-feeds/sync", { full: false });
        await this.loadFeeds();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

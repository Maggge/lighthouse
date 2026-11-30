// One CVE: description, CVSS, exploitation status, advisories and affected systems.

import { api } from "../api.js";
import { href, route } from "../router.js";
import { ago, findingPackage, fmtDate, KevBadge, plural, SeverityBadge } from "../util.js";

export default {
  components: { SeverityBadge, KevBadge },
  template: `
    <div class="page">
      <div class="muted small" style="margin-bottom:6px"><a href="#/vulns">← Schwachstellen</a></div>
      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="!cve && !error" class="loading">Lade …</div>
      <template v-if="cve">
        <div class="host-head" style="margin-bottom:12px">
          <div style="min-width:0">
            <h1 class="mono" style="font-size:24px; margin-bottom:6px">{{ cve.id }}</h1>
            <div class="host-vulns">
              <SeverityBadge :severity="worstSeverity" :score="cve.cvss_score" />
              <KevBadge v-if="cve.kev" />
              <span class="muted small" v-if="cve.published">veröffentlicht {{ fmtDay(cve.published) }}</span>
              <span class="muted small mono" v-if="cve.cvss_vector">{{ cve.cvss_vector }}</span>
            </div>
          </div>
          <div class="link-row">
            <a v-for="(url, label) in cve.links" :key="label" class="btn" :href="url" target="_blank" rel="noopener noreferrer">{{ label }} ↗</a>
          </div>
        </div>

        <div v-if="cve.kev" class="notice warn" style="margin-bottom:16px">
          <strong>Wird aktiv ausgenutzt.</strong> Seit {{ fmtDay(cve.kev_added) }} im CISA-Katalog
          <template v-if="cve.kev_name">(„{{ cve.kev_name }}“)</template>.
          <template v-if="cve.kev_ransomware"> Bekannt aus Ransomware-Kampagnen.</template>
          <template v-if="cve.kev_due_date"> Frist für US-Bundesbehörden: {{ fmtDay(cve.kev_due_date) }}.</template>
        </div>

        <div class="card card-body" style="margin-bottom:16px" v-if="cve.details || cve.summary">
          <h3>Beschreibung</h3>
          <div class="cve-details" :class="{clamped: !expanded && long}">{{ cve.details || cve.summary }}</div>
          <button v-if="long" class="ghost" style="margin-top:6px" @click="expanded = !expanded">{{ expanded ? 'Weniger' : 'Mehr anzeigen' }}</button>
        </div>

        <div class="card" style="margin-bottom:16px">
          <div class="card-body" style="padding-bottom:0">
            <h3>Betroffene Systeme</h3>
            <p class="muted" style="margin-top:0" v-if="cve.hosts.length">
              {{ plural(systems, 'System', 'Systeme') }} betroffen,
              <template v-if="fixable === cve.hosts.length">für alle gibt es ein Update.</template>
              <template v-else-if="fixable">für {{ fixable }} gibt es ein Update.</template>
              <template v-else>noch kein Fix der Distribution verfügbar.</template>
            </p>
          </div>
          <div v-if="!cve.hosts.length" class="empty">Kein überwachtes System ist betroffen.</div>
          <div v-else class="table-wrap">
            <table>
              <thead><tr><th>System</th><th>Betriebssystem</th><th>Paket</th><th>Installiert → Update</th><th>Schwere</th><th>Seit</th></tr></thead>
              <tbody>
                <tr v-for="h in cve.hosts" :key="h.host_id + h.package">
                  <td><a :href="hostHref(h.host_id)">{{ h.name }}</a>
                    <div class="muted small" v-if="h.parent_name">Container auf {{ h.parent_name }}</div></td>
                  <td class="small">{{ h.os || '–' }}</td>
                  <td><span class="mono" :title="findingPackage(h).allNames">{{ findingPackage(h).names }}</span>
                    <div v-if="findingPackage(h).source" class="muted small">Quellpaket {{ findingPackage(h).source }}</div></td>
                  <td class="mono small version-arrow">{{ findingPackage(h).installed }}
                    <template v-if="h.fixed_version"> → <span class="to">{{ h.fixed_version }}</span></template>
                    <span v-else class="muted"> · noch kein Fix</span></td>
                  <td><SeverityBadge :severity="h.severity" /></td>
                  <td class="nowrap muted" :title="fmtDate(h.first_seen)">{{ ago(h.first_seen) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card card-body" v-if="cve.advisories.length">
          <h3>Advisories der Distributionen</h3>
          <ul class="member-list">
            <li v-for="a in cve.advisories" :key="a.id">
              <span class="badge">{{ a.source }}</span>
              <a :href="a.url" target="_blank" rel="noopener noreferrer" class="mono">{{ a.id }}</a>
              <span class="muted small" v-if="a.summary && !a.summary.startsWith(cve.id)">{{ a.summary.slice(0, 90) }}</span>
              <span class="addr"><SeverityBadge :severity="a.severity" /></span>
            </li>
          </ul>
        </div>
      </template>
    </div>`,
  data() {
    return { cve: null, error: null, expanded: false };
  },
  computed: {
    long() { return (this.cve?.details || "").length > 600; },
    systems() { return new Set(this.cve.hosts.map((h) => h.host_id)).size; },
    fixable() { return this.cve.hosts.filter((h) => h.fixed_version).length; },
    // the distribution ratings of the affected packages count more than the generic CVSS rating
    worstSeverity() {
      const order = ["critical", "high", "medium", "low", "negligible", "unknown"];
      const all = this.cve.hosts.map((h) => h.severity);
      return all.length ? all.sort((a, b) => order.indexOf(a) - order.indexOf(b))[0] : this.cve.severity;
    },
  },
  async created() {
    try {
      this.cve = await api(`/vulns/${route.params.id}`);
      document.title = `${this.cve.id} · Lighthouse`;
    } catch (e) {
      this.error = e.status === 404 ? e.message : `Fehler: ${e.message}`;
    }
  },
  unmounted() { document.title = "Lighthouse"; },
  methods: {
    ago, fmtDate, plural, findingPackage,
    fmtDay(v) { return v ? new Date(v).toLocaleDateString("de-AT") : "–"; },
    hostHref(id) { return href(`/hosts/${id}`, { tab: "vulns" }); },
  },
};

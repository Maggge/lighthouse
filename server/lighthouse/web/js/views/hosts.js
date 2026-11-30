// Host and container list with filters.

import { api, isAdmin } from "../api.js";
import AddHostDialog from "./add-host-dialog.js";
import { go, href, route } from "../router.js";
import { ago, fmtNumber, hostTitle, KindBadge, OsBadge, SeverityBadge, stateClass } from "../util.js";

export default {
  components: { OsBadge, KindBadge, AddHostDialog, SeverityBadge },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Hosts &amp; Container</h1>
          <div class="muted" v-if="rows">{{ rows.length }}{{ rows.length >= limit ? '+' : '' }} Einträge</div>
        </div>
        <button v-if="admin" class="primary" @click="$refs.addHost.open()">Host hinzufügen</button>
      </div>
      <AddHostDialog v-if="admin" ref="addHost" @enrolled="load" />
      <form class="card card-body toolbar" style="margin-bottom:16px" @submit.prevent="apply">
        <label class="field" style="flex:1; min-width:200px">
          <span>Name, FQDN oder Image</span>
          <input type="search" v-model="form.q" placeholder="z. B. web oder nginx">
        </label>
        <label class="field">
          <span>Typ</span>
          <select v-model="form.kind" @change="apply">
            <option value="">Hosts und Container</option>
            <option value="host">nur Hosts</option>
            <option value="container">nur Container</option>
          </select>
        </label>
        <label class="field">
          <span>Betriebssystem</span>
          <select v-model="form.os" @change="apply">
            <option value="">alle</option>
            <option v-for="o in osList" :key="o.key" :value="o.key">{{ o.label }} ({{ o.hosts + o.containers }})</option>
          </select>
        </label>
        <label class="check" style="min-height:34px"><input type="checkbox" v-model="form.include_inactive" @change="apply"> entfernte Container</label>
        <button class="primary" type="submit">Filtern</button>
      </form>

      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="loading && !rows" class="loading">Lade …</div>
      <div v-else-if="rows" class="card">
        <div v-if="!rows.length" class="empty">Keine Einträge.</div>
        <div v-else class="table-wrap">
          <table>
            <thead><tr>
              <th>Name</th><th>Typ</th><th>Betriebssystem</th><th>Kernel / Image</th><th>Arch</th><th>Schwachstellen</th><th>Zuletzt gesehen</th><th>Status</th>
            </tr></thead>
            <tbody>
              <tr v-for="h in rows" :key="h.id" class="clickable" @click="open(h)">
                <td>
                  <a :href="hostHref(h.id)" @click.stop><strong>{{ title(h) }}</strong></a>
                  <div v-if="h.parent_id" class="muted small">auf {{ parentName(h) }}</div>
                </td>
                <td><KindBadge :host="h" /></td>
                <td><OsBadge :os="h" /></td>
                <td class="mono small">{{ h.kind === 'container' ? h.image : h.kernel_release }}</td>
                <td class="mono small muted">{{ h.architecture }}</td>
                <td class="nowrap">
                  <a v-if="vulns[h.id]" :href="vulnHref(h.id)" @click.stop class="host-vuln-chip"
                     :title="vulns[h.id].total + ' Treffer, ' + vulns[h.id].fixable + ' mit Update'">
                    <SeverityBadge :severity="vulns[h.id].worst" /> {{ fmtNumber(vulns[h.id].total) }}
                  </a>
                </td>
                <td class="nowrap" :title="h.last_seen">{{ ago(h.last_seen) }}</td>
                <td>
                  <span v-if="!h.is_active" class="badge danger">entfernt</span>
                  <span v-else-if="h.kind === 'container'" class="badge" :class="stateClass(h.container_state)">{{ h.container_state }}</span>
                  <span v-else-if="h.token_revoked" class="badge warn">Token gesperrt</span>
                  <span v-else class="badge ok">aktiv</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>`,
  data() {
    return {
      form: this.formFromRoute(), rows: null, parents: {}, osList: [], loading: false, error: null, limit: 1000, vulns: {},
    };
  },
  computed: {
    admin() { return isAdmin(); },
  },
  created() {
    this.$watch(() => JSON.stringify(route.query), () => { this.form = this.formFromRoute(); this.load(); });
    this.load();
    api("/os").then((list) => {
      this.osList = list.map((o) => ({
        ...o,
        key: `${o.os_id || ""}|${o.os_version_id || ""}`,
        label: o.os_pretty_name || [o.os_id, o.os_version_id].filter(Boolean).join(" ") || "unbekannt",
      }));
    }).catch(() => {});
  },
  methods: {
    ago,
    fmtNumber,
    vulnHref(id) { return href(`/hosts/${id}`, { tab: "vulns" }); },
    async loadVulns() {
      try {
        const list = await api("/vulns/hosts");
        this.vulns = Object.fromEntries(list.map((v) => [v.host_id, v]));
      } catch { /* column stays empty */ }
    },
    stateClass,
    title: hostTitle,
    formFromRoute() {
      const q = route.query;
      const os = q.os_id ? `${q.os_id}|${q.os_version_id || ""}` : "";
      return { q: q.q || "", kind: q.kind || "", os, include_inactive: q.include_inactive === "true" };
    },
    apply() {
      const [osId, osVersion] = this.form.os ? this.form.os.split("|") : ["", ""];
      go("/hosts", {
        q: this.form.q.trim(), kind: this.form.kind, os_id: osId, os_version_id: osVersion,
        include_inactive: this.form.include_inactive ? "true" : "",
      });
    },
    async load() {
      const q = route.query;
      this.loading = true;
      this.error = null;
      try {
        const rows = await api("/hosts", {
          q: q.q, kind: q.kind, os_id: q.os_id, os_version_id: q.os_version_id,
          include_inactive: q.include_inactive === "true" ? "true" : "", limit: this.limit,
        });
        // parent host names for containers (not part of the container rows)
        const missing = [...new Set(rows.filter((h) => h.parent_id).map((h) => h.parent_id))]
          .filter((id) => !rows.some((h) => h.id === id) && !this.parents[id]);
        const fetched = await Promise.all(missing.map((id) => api(`/hosts/${id}`).catch(() => null)));
        for (const h of [...rows, ...fetched.filter(Boolean)]) this.parents[h.id] = h.hostname;
        this.rows = rows;
        this.loadVulns();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    parentName(h) { return this.parents[h.parent_id] || `#${h.parent_id}`; },
    hostHref(id) { return href(`/hosts/${id}`); },
    open(h) { location.hash = this.hostHref(h.id); },
  },
};

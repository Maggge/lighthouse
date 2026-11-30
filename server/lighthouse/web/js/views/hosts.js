// Host and container list with filters.

import { api, isAdmin } from "../api.js";
import AddHostDialog from "./add-host-dialog.js";
import { go, href, route } from "../router.js";
import { ago, fmtNumber, hostTitle, KindBadge, OsBadge, SeverityBadge, stateClass } from "../util.js";

// collapsed host groups: per browser, a convenience only
const COLLAPSED_KEY = "lighthouse.hosts.collapsed";

function loadCollapsed() {
  try {
    return JSON.parse(localStorage.getItem(COLLAPSED_KEY) || "{}");
  } catch {
    return {};
  }
}

function saveCollapsed(value) {
  try {
    localStorage.setItem(COLLAPSED_KEY, JSON.stringify(Object.fromEntries(Object.entries(value).filter(([, v]) => v))));
  } catch { /* private mode: not remembered */ }
}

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
          <table class="host-table">
            <thead><tr>
              <th>Name
                <button v-if="groupsWithChildren" type="button" class="ghost tiny" @click.stop="toggleAll"
                        :title="allCollapsed ? 'Alle Container zeigen' : 'Container ausblenden'">{{ allCollapsed ? 'alle aufklappen' : 'alle zuklappen' }}</button>
              </th><th>Typ</th><th>Betriebssystem</th><th>Kernel / Image</th><th>Arch</th><th>Schwachstellen</th><th>Zuletzt gesehen</th><th>Status</th>
            </tr></thead>
            <tbody>
              <tr v-for="r in displayRows" :key="r.h.id" class="clickable"
                  :class="{'child-row': r.child, 'group-row': !r.child, 'ghost-row': r.ghost, 'last-child': r.last}" @click="open(r.h)">
                <td class="name-cell"><div class="name-inner">
                  <span class="tree" v-if="r.child" aria-hidden="true"></span>
                  <button v-if="!r.child && r.children" type="button" class="ghost tree-toggle" @click.stop="toggle(r.h.id)"
                          :aria-expanded="!collapsed[r.h.id]" :title="collapsed[r.h.id] ? 'Container zeigen' : 'Container ausblenden'">
                    <span class="chev" :class="{open: !collapsed[r.h.id]}">›</span></button>
                  <span v-else-if="!r.child" class="tree-toggle-space"></span>
                  <span class="name-text">
                    <a :href="hostHref(r.h.id)" @click.stop><strong>{{ title(r.h) }}</strong></a>
                    <div v-if="r.ghost" class="muted small">passt nicht zum Filter, {{ r.children }} Container darunter</div>
                    <div v-else-if="!r.child && r.children" class="muted small">{{ r.children }} Container<template v-if="collapsed[r.h.id]"> (zugeklappt)</template></div>
                  </span>
                </div></td>
                <td><KindBadge :host="r.h" /></td>
                <td><OsBadge :os="r.h" /></td>
                <td class="mono small">{{ r.h.kind === 'container' ? r.h.image : r.h.kernel_release }}</td>
                <td class="mono small muted">{{ r.h.architecture }}</td>
                <td class="nowrap">
                  <a v-if="vulns[r.h.id]" :href="vulnHref(r.h.id)" @click.stop class="host-vuln-chip"
                     :title="vulns[r.h.id].total + ' Treffer, ' + vulns[r.h.id].fixable + ' mit Update'">
                    <SeverityBadge :severity="vulns[r.h.id].worst" /> {{ fmtNumber(vulns[r.h.id].total) }}
                  </a>
                </td>
                <td class="nowrap" :title="r.h.last_seen">{{ ago(r.h.last_seen) }}</td>
                <td>
                  <span v-if="!r.h.is_active" class="badge danger">entfernt</span>
                  <span v-else-if="r.h.kind === 'container'" class="badge" :class="stateClass(r.h.container_state)">{{ r.h.container_state }}</span>
                  <span v-else-if="r.h.token_revoked" class="badge warn">Token gesperrt</span>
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
      collapsed: loadCollapsed(),
    };
  },
  computed: {
    admin() { return isAdmin(); },
    // hosts with their containers below; a container whose host is not in the result (filter)
    // gets that host as a greyed-out group header
    groups() {
      if (!this.rows) return [];
      const children = new Map();
      for (const h of this.rows) {
        if (h.parent_id) {
          if (!children.has(h.parent_id)) children.set(h.parent_id, []);
          children.get(h.parent_id).push(h);
        }
      }
      const groups = this.rows.filter((h) => !h.parent_id).map((h) => ({ host: h, ghost: false }));
      for (const pid of children.keys()) {
        if (!groups.some((g) => g.host.id === pid)) {
          groups.push({ host: this.parents[pid] || { id: pid, kind: "host", hostname: `#${pid}`, is_active: true }, ghost: true });
        }
      }
      const name = (h) => (h.hostname || "").toLowerCase();
      groups.sort((a, b) => name(a.host).localeCompare(name(b.host)));
      for (const g of groups) {
        g.children = (children.get(g.host.id) || [])
          .sort((a, b) => (a.container_name || "").localeCompare(b.container_name || ""));
      }
      return groups;
    },
    displayRows() {
      const out = [];
      for (const g of this.groups) {
        out.push({ h: g.host, child: false, ghost: g.ghost, children: g.children.length });
        if (this.collapsed[g.host.id]) continue;
        g.children.forEach((c, i) => out.push({ h: c, child: true, last: i === g.children.length - 1 }));
      }
      return out;
    },
    groupsWithChildren() { return this.groups.filter((g) => g.children.length); },
    allCollapsed() { return this.groupsWithChildren.length > 0 && this.groupsWithChildren.every((g) => this.collapsed[g.host.id]); },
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
        for (const h of [...rows, ...fetched.filter(Boolean)]) if (h.kind === "host") this.parents[h.id] = h;
        this.rows = rows;
        this.loadVulns();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    toggle(id) {
      this.collapsed = { ...this.collapsed, [id]: !this.collapsed[id] };
      saveCollapsed(this.collapsed);
    },
    toggleAll() {
      const collapse = !this.allCollapsed;
      this.collapsed = Object.fromEntries(this.groupsWithChildren.map((g) => [g.host.id, collapse]));
      saveCollapsed(this.collapsed);
    },
    hostHref(id) { return href(`/hosts/${id}`); },
    open(h) { location.hash = this.hostHref(h.id); },
  },
};

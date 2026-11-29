// systemd units across all hosts and containers.

import { api } from "../api.js";
import { href, route } from "../router.js";
import { KindBadge, plural, stateClass } from "../util.js";

export default {
  components: { KindBadge },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Dienste: <span class="mono">{{ name }}</span></h1>
          <div class="muted" v-if="rows">{{ plural(rows.length, 'Unit', 'Units') }} auf {{ plural(systems, 'System', 'Systemen') }}</div>
        </div>
      </div>
      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="loading" class="loading">Lade …</div>
      <div v-else-if="rows" class="card">
        <div v-if="!rows.length" class="empty">Keine Units gefunden.</div>
        <div v-else class="table-wrap">
          <table>
            <thead><tr><th>System</th><th>Typ</th><th>Unit</th><th>Zustand</th><th>Autostart</th><th>Paket</th></tr></thead>
            <tbody>
              <tr v-for="r in rows" :key="r.host_id + r.name">
                <td><a :href="hostHref(r.host_id)">{{ r.kind === 'container' ? r.container_name : r.hostname }}</a></td>
                <td><KindBadge :host="r" /></td>
                <td class="mono">{{ r.name }}</td>
                <td><span class="badge" :class="stateClass(r.active_state)">{{ r.active_state || '–' }}</span></td>
                <td>{{ r.unit_file_state || '–' }}</td>
                <td class="mono small">{{ r.package_name || '' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>`,
  data() {
    return { rows: null, loading: false, error: null };
  },
  computed: {
    name() { return route.query.name || ""; },
    systems() { return new Set((this.rows || []).map((r) => r.host_id)).size; },
  },
  watch: {
    name: { immediate: true, handler() { this.load(); } },
  },
  methods: {
    plural,
    stateClass,
    async load() {
      if (!this.name) return;
      this.loading = true;
      this.error = null;
      try {
        this.rows = await api("/services", { name: this.name });
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    hostHref(id) { return href(`/hosts/${id}`); },
  },
};

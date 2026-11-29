// Package search across all hosts and containers, with version ranges.

import { api } from "../api.js";
import { go, href, route } from "../router.js";
import { fmtNumber, KindBadge, OsBadge, plural } from "../util.js";

const MODES = {
  name: { param: "name", label: "Paketname (exakt)" },
  source_name: { param: "source_name", label: "Quellpaket (exakt)" },
  like: { param: "like", label: "Name enthält" },
};

export default {
  components: { OsBadge, KindBadge },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Pakete</h1>
          <div class="muted">Wo ist welches Paket in welcher Version installiert?</div>
        </div>
      </div>

      <form class="card card-body toolbar" style="margin-bottom:16px" @submit.prevent="submit">
        <label class="field">
          <span>Suchen nach</span>
          <select v-model="form.mode">
            <option v-for="(m, key) in modes" :key="key" :value="key">{{ m.label }}</option>
          </select>
        </label>
        <label class="field" style="flex:1; min-width:180px">
          <span>Paket</span>
          <input type="text" v-model="form.term" placeholder="z. B. openssl" required>
        </label>
        <label class="field" style="min-width:200px">
          <span>Version</span>
          <input type="text" v-model="form.version" placeholder="<3.0.15 oder >=1.24,<1.26">
        </label>
        <label class="field">
          <span>Betriebssystem</span>
          <select v-model="form.os_id">
            <option value="">alle</option>
            <option v-for="o in osIds" :key="o" :value="o">{{ o }}</option>
          </select>
        </label>
        <button class="primary" type="submit">Suchen</button>
      </form>

      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="loading" class="loading">Suche …</div>

      <template v-else-if="rows">
        <div class="card card-body" style="margin-bottom:16px" v-if="versions.length">
          <h3>{{ plural(rows.length, 'Installation', 'Installationen') }} · {{ plural(versions.length, 'Version', 'Versionen') }}</h3>
          <div class="versions">
            <button v-for="v in versions" :key="v.version" @click="pickVersion(v.version)" :title="'Nur ' + v.version + ' anzeigen'">
              {{ v.version }} <span class="n">{{ v.count }}</span>
            </button>
          </div>
        </div>
        <div class="card">
          <div v-if="!rows.length" class="empty">Keine Installationen gefunden.</div>
          <div v-else class="table-wrap">
            <table>
              <thead><tr>
                <th>System</th><th>Typ</th><th>Betriebssystem</th><th>Paket</th><th>Version</th><th>Arch</th><th>Quellpaket</th>
              </tr></thead>
              <tbody>
                <tr v-for="r in rows" :key="r.host_id + r.manager + r.name + r.arch + r.version">
                  <td><a :href="hostHref(r.host_id)">{{ r.kind === 'container' ? r.container_name : r.hostname }}</a>
                    <div v-if="r.kind === 'container'" class="muted small">auf {{ r.hostname }}</div></td>
                  <td><KindBadge :host="r" /></td>
                  <td><OsBadge :os="r" short /></td>
                  <td class="mono">{{ r.name }} <span class="muted small">{{ r.manager }}</span></td>
                  <td class="mono">{{ r.version }}</td>
                  <td class="mono muted">{{ r.arch }}</td>
                  <td class="mono small">{{ r.source_name }} <span class="muted">{{ r.source_version !== r.version ? r.source_version : '' }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>
      <div v-else class="card"><div class="empty">
        Paketname eingeben. Versionsbereiche werden nach den Regeln des jeweiligen Paketmanagers verglichen
        (dpkg, rpm, pacman, apk). <code>&lt;3.13.0</code> ignoriert Epoch und Revision, <code>&lt;3.0.15-1</code> vergleicht genau.
      </div></div>
    </div>`,
  data() {
    return { form: this.formFromRoute(), modes: MODES, rows: null, loading: false, error: null, osIds: [] };
  },
  computed: {
    versions() {
      // rows come sorted by version from the server; keep that order
      const counts = new Map();
      for (const r of this.rows || []) counts.set(r.version, (counts.get(r.version) || 0) + 1);
      return [...counts.entries()].map(([version, count]) => ({ version, count }));
    },
  },
  created() {
    this.$watch(() => JSON.stringify(route.query), () => { this.form = this.formFromRoute(); this.load(); });
    this.load();
    api("/os").then((list) => { this.osIds = [...new Set(list.map((o) => o.os_id).filter(Boolean))].sort(); }).catch(() => {});
  },
  methods: {
    fmt: fmtNumber,
    plural,
    formFromRoute() {
      const q = route.query;
      return { mode: MODES[q.mode] ? q.mode : "name", term: q.term || "", version: q.version || "", os_id: q.os_id || "" };
    },
    submit() {
      go("/packages", { ...this.form, term: this.form.term.trim(), version: this.form.version.replace(/\s+/g, "") });
    },
    pickVersion(v) {
      go("/packages", { ...this.form, version: "=" + v });
    },
    async load() {
      const f = this.formFromRoute();
      if (!f.term) { this.rows = null; return; }
      this.loading = true;
      this.error = null;
      try {
        this.rows = await api("/packages", { [MODES[f.mode].param]: f.term, version: f.version, os_id: f.os_id });
      } catch (e) {
        this.error = e.message;
        this.rows = null;
      } finally {
        this.loading = false;
      }
    },
    hostHref(id) { return href(`/hosts/${id}`); },
  },
};

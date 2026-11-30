// Global search: CVEs, hosts, containers, operating systems, packages, services, IPs, ports.

import { api } from "../api.js";
import { href, route } from "../router.js";
import { fmtNumber, KevBadge, KindBadge, OsBadge, plural, SeverityBadge, stateClass } from "../util.js";

export default {
  components: { OsBadge, KindBadge, SeverityBadge, KevBadge },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Suche nach „{{ q }}“</h1>
          <div class="muted" v-if="result">{{ totalText }}</div>
        </div>
      </div>
      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="loading" class="loading">Suche …</div>
      <div v-else-if="result && total === 0" class="card"><div class="empty">
        Keine Treffer. Versionsbereiche sucht man direkt, z. B. <code>openssl &lt;3.0.15</code>.
      </div></div>
      <div v-else-if="result" class="results">
        <section class="card" v-if="(result.cves || []).length">
          <div class="section-head"><h2>Schwachstellen</h2><span class="badge">{{ result.cves.length }}</span></div>
          <ul class="result-list">
            <li v-for="c in result.cves" :key="c.id"><a :href="cveHref(c.id)">
              <span class="grow"><strong class="mono">{{ c.id }}</strong> <KevBadge v-if="c.kev" />
                <div class="muted small" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:420px">{{ c.summary }}</div></span>
              <SeverityBadge :severity="c.severity" />
              <span class="muted small nowrap">{{ c.hosts ? plural(c.hosts, 'System', 'Systeme') : 'nicht betroffen' }}</span>
            </a></li>
          </ul>
        </section>
        <section class="card" v-if="(result.devices || []).length">
          <div class="section-head"><h2>Unbekannte Geräte</h2><span class="badge">{{ result.devices.length }}</span></div>
          <ul class="result-list">
            <li v-for="d in result.devices" :key="d.id"><a href="#/map">
              <span class="grow"><strong class="mono">{{ d.address }}</strong>
                <span class="muted small"> {{ d.label || d.hostname || '' }}</span></span>
              <span class="muted small nowrap">{{ d.ports.length ? 'Ports ' + d.ports.slice(0, 5).join(', ') : 'keine offenen Ports' }}</span>
            </a></li>
          </ul>
        </section>
        <section class="card" v-if="result.hosts.length">
          <div class="section-head"><h2>Hosts</h2><span class="badge">{{ result.hosts.length }}</span></div>
          <ul class="result-list">
            <li v-for="h in result.hosts" :key="h.id"><a :href="hostHref(h.id)">
              <span class="grow"><strong>{{ h.hostname }}</strong></span>
              <OsBadge :os="h" short />
            </a></li>
          </ul>
        </section>

        <section class="card" v-if="result.containers.length">
          <div class="section-head"><h2>Container</h2><span class="badge">{{ result.containers.length }}</span></div>
          <ul class="result-list">
            <li v-for="c in result.containers" :key="c.id"><a :href="hostHref(c.id)">
              <span class="grow"><strong>{{ c.container_name }}</strong>
                <span class="muted small"> auf {{ c.parent_hostname }} · </span><span class="mono small muted">{{ c.image }}</span></span>
              <span class="badge" :class="stateClass(c.container_state)">{{ c.container_state }}</span>
            </a></li>
          </ul>
        </section>

        <section class="card" v-if="result.os.length">
          <div class="section-head"><h2>Betriebssysteme</h2><span class="badge">{{ result.os.length }}</span></div>
          <ul class="result-list">
            <li v-for="o in result.os" :key="o.os_id + o.os_version_id + o.os_pretty_name">
              <a :href="osHref(o)">
                <span class="grow"><OsBadge :os="o" /></span>
                <span class="muted small nowrap">{{ plural(o.hosts, 'Host', 'Hosts') }} · {{ o.containers }} Container</span>
              </a>
            </li>
          </ul>
        </section>

        <section class="card" v-if="result.packages.length">
          <div class="section-head"><h2>Pakete</h2><span class="badge">{{ result.packages.length }}</span></div>
          <ul class="result-list">
            <li v-for="p in result.packages" :key="p.manager + p.name"><a :href="packageHref(p)">
              <span class="grow"><strong class="mono">{{ p.name }}</strong> <span class="muted small">{{ p.manager }}</span></span>
              <span class="muted small nowrap">auf {{ plural(p.hosts, 'System', 'Systemen') }} · {{ plural(p.versions, 'Version', 'Versionen') }}</span>
            </a></li>
          </ul>
        </section>

        <section class="card" v-if="result.services.length">
          <div class="section-head"><h2>Dienste</h2><span class="badge">{{ result.services.length }}</span></div>
          <ul class="result-list">
            <li v-for="s in result.services" :key="s.name"><a :href="serviceHref(s)">
              <span class="grow mono">{{ s.name }}</span>
              <span class="muted small nowrap">{{ s.active }} aktiv · auf {{ plural(s.hosts, 'System', 'Systemen') }}</span>
            </a></li>
          </ul>
        </section>

        <section class="card" v-if="result.addresses.length">
          <div class="section-head"><h2>IP-Adressen</h2><span class="badge">{{ result.addresses.length }}</span></div>
          <ul class="result-list">
            <li v-for="a in result.addresses" :key="a.host_id + a.address"><a :href="hostHref(a.host_id)">
              <span class="mono">{{ a.address }}/{{ a.prefix_len }}</span>
              <span class="grow">{{ where(a) }}</span>
              <span class="muted small mono">{{ a.interface }}</span>
            </a></li>
          </ul>
        </section>

        <section class="card" v-if="result.ports.length">
          <div class="section-head"><h2>Ports</h2><span class="badge">{{ result.ports.length }}</span></div>
          <ul class="result-list">
            <li v-for="p in result.ports" :key="p.host_id + p.protocol + p.bind_address + p.port"><a :href="hostHref(p.host_id)">
              <span class="mono nowrap">{{ p.protocol }}/{{ p.port }}</span>
              <span class="grow">{{ where(p) }} <span class="muted small">{{ p.process_name }}</span></span>
              <span class="muted small mono">{{ p.bind_address }}</span>
            </a></li>
          </ul>
        </section>
      </div>
    </div>`,
  data() {
    return { result: null, loading: false, error: null };
  },
  computed: {
    q() { return route.query.q || ""; },
    total() {
      const r = this.result;
      return r ? ["cves", "devices", "hosts", "containers", "os", "packages", "services", "addresses", "ports"].reduce((n, k) => n + (r[k] || []).length, 0) : 0;
    },
    totalText() { return `${fmtNumber(this.total)} Treffer`; },
  },
  watch: {
    q: { immediate: true, handler() { this.load(); } },
  },
  methods: {
    fmt: fmtNumber,
    plural,
    stateClass,
    async load() {
      if (!this.q) { this.result = null; return; }
      this.loading = true;
      this.error = null;
      try {
        this.result = await api("/search", { q: this.q, limit: 25 });
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    cveHref(id) { return href(`/vulns/${id}`); },
    hostHref(id) { return href(`/hosts/${id}`); },
    osHref(o) { return href("/hosts", { os_id: o.os_id, os_version_id: o.os_version_id, kind: "" }); },
    packageHref(p) { return href("/packages", { mode: "name", term: p.name }); },
    serviceHref(s) { return href("/services", { name: s.name }); },
    where(x) { return x.kind === "container" ? `${x.container_name} (Container)` : x.hostname; },
  },
};

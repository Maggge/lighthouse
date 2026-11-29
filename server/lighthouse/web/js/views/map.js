// Node map: subnets, hosts and containers as a graph (Cytoscape.js).

import cytoscape from "cytoscape";
import { api } from "../api.js";
import { href } from "../router.js";
import { ago, OsBadge, osColor, plural, stateClass } from "../util.js";

const SETTINGS_KEY = "lighthouse.map";

function loadSettings() {
  try {
    return { containers: true, ipv6: false, layout: "cose", ...JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}") };
  } catch {
    return { containers: true, ipv6: false, layout: "cose" };
  }
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function graphStyle() {
  const fg = cssVar("--fg");
  const bg = cssVar("--bg");
  const muted = cssVar("--muted");
  const accent = cssVar("--accent");
  const mono = cssVar("--mono");
  const sans = cssVar("--sans");
  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        "font-family": sans,
        "font-size": 11,
        color: fg,
        "text-valign": "bottom",
        "text-margin-y": 4,
        "text-outline-width": 2.5,
        "text-outline-color": bg,
        "background-color": "data(color)",
        width: 30,
        height: 30,
        "overlay-opacity": 0,
      },
    },
    { selector: "node[type='host']", style: { width: 36, height: 36, "font-size": 12, "font-weight": 600 } },
    { selector: "node[type='container']", style: { shape: "round-rectangle", width: 20, height: 20, "font-size": 10 } },
    {
      selector: "node[type='container'][state != 'running']",
      style: { "background-opacity": 0.3, "border-width": 1.5, "border-style": "dashed", "border-color": "data(color)" },
    },
    {
      selector: "node[type='subnet']",
      style: {
        shape: "round-rectangle",
        width: "data(w)",
        height: 24,
        "text-valign": "center",
        "text-margin-y": 0,
        "text-outline-width": 0,
        "font-family": mono,
        "font-size": 10.5,
        "background-color": cssVar("--subnet"),
        "border-width": 1.5,
        "border-color": cssVar("--subnet-border"),
      },
    },
    { selector: "node[type='subnet'][?local]", style: { "border-style": "dashed", height: 20, "font-size": 9.5, color: muted } },
    {
      selector: "edge",
      style: { width: 1.5, "line-color": cssVar("--edge"), "curve-style": "bezier", "overlay-opacity": 0 },
    },
    { selector: "edge[type='container']", style: { "line-style": "dashed" } },
    {
      selector: "edge.show-label",
      style: {
        label: "data(label)",
        "font-family": mono,
        "font-size": 9.5,
        color: muted,
        "text-background-color": bg,
        "text-background-opacity": 0.9,
        "text-background-padding": 2,
        "text-rotation": "autorotate",
      },
    },
    { selector: ".faded", style: { opacity: 0.12 } },
    { selector: "node.match", style: { "border-width": 3, "border-color": accent, "border-style": "solid" } },
    { selector: "node:selected", style: { "border-width": 3.5, "border-color": accent, "border-style": "solid" } },
    { selector: "edge:selected, edge.hl", style: { "line-color": accent, width: 2.5 } },
  ];
}

function layoutOptions(name, cy) {
  if (name === "concentric") {
    return {
      name,
      animate: false,
      concentric: (n) => (n.data("type") === "subnet" ? (n.data("local") ? 2 : 3) : n.data("type") === "host" ? 2 : 1),
      levelWidth: () => 1,
      minNodeSpacing: 24,
      padding: 40,
    };
  }
  if (name === "breadthfirst") {
    const roots = cy.nodes("[type='subnet'][!local]");
    return {
      name,
      animate: false,
      directed: false,
      roots: roots.length ? roots : cy.nodes("[type='host']"),
      spacingFactor: 1.1,
      padding: 40,
    };
  }
  return {
    name: "cose",
    animate: false,
    randomize: true,
    nodeDimensionsIncludeLabels: true,
    nodeRepulsion: (n) => (n.data("type") === "subnet" ? 16000 : n.data("type") === "host" ? 9000 : 3000),
    idealEdgeLength: (e) => (e.data("type") === "container" ? 35 : e.target().data("local") ? 45 : 100),
    edgeElasticity: (e) => (e.target().data("local") ? 200 : 100),
    gravity: 0.3,
    numIter: 2500,
    componentSpacing: 90,
    padding: 40,
  };
}

export default {
  components: { OsBadge },
  template: `
    <div class="map-layout">
      <div class="map-toolbar">
        <label class="check"><input type="checkbox" v-model="settings.containers" @change="reload"> Container</label>
        <label class="check"><input type="checkbox" v-model="settings.ipv6" @change="reload"> IPv6-Netze</label>
        <input type="search" v-model="filter" placeholder="In der Karte hervorheben …" aria-label="Knoten filtern">
        <select v-model="settings.layout" @change="relayout" aria-label="Layout">
          <option value="cose">Layout: Kräfte</option>
          <option value="concentric">Layout: Ringe</option>
          <option value="breadthfirst">Layout: Baum</option>
        </select>
        <button @click="relayout">Neu anordnen</button>
        <button @click="fit">Einpassen</button>
        <span class="muted small">{{ statsText }}</span>
      </div>
      <div class="map-body">
        <div ref="canvas" class="map-canvas"></div>
        <div v-if="loading" class="map-overlay">Lade Karte …</div>
        <div v-else-if="error" class="map-overlay"><div class="error">{{ error }}</div></div>
        <div v-else-if="isEmpty" class="map-overlay">
          <div class="empty">Noch keine Hosts erfasst. Installiere den Agent auf einem Host (<code>agent/install.sh</code>).</div>
        </div>

        <div class="card map-legend" v-if="legend.length">
          <div class="row"><span class="shape host"></span>Host</div>
          <div class="row"><span class="shape container"></span>Container</div>
          <div class="row"><span class="shape subnet"></span>Subnetz</div>
          <div class="row"><span class="shape subnet local"></span>Lokales Netz (Docker, Podman, libvirt)</div>
          <div class="row" v-for="o in legend" :key="o.id" style="margin-top:2px">
            <span class="dot" :style="{background: o.color}"></span>{{ o.id }} <span class="muted">({{ o.count }})</span>
          </div>
        </div>

        <aside class="card map-panel" v-if="selected">
          <button class="ghost close" @click="clearSelection" aria-label="Schließen">✕</button>
          <div class="card-body" v-if="selected.type === 'subnet'">
            <div>
              <h3>{{ selected.local ? 'Lokales Netz' : 'Subnetz' }}</h3>
              <h1 class="mono" style="font-size:18px">{{ selected.label }}</h1>
              <div class="muted" v-if="selected.name">{{ selected.name }}</div>
            </div>
            <dl class="kv">
              <dt>Familie</dt><dd>IPv{{ selected.family }}</dd>
              <dt v-if="selected.vlan">VLAN</dt><dd v-if="selected.vlan">{{ selected.vlan }}</dd>
              <dt v-if="selected.local">Host</dt><dd v-if="selected.local">{{ ownerLabel }}</dd>
              <dt>Mitglieder</dt><dd>{{ neighbors.length }}</dd>
            </dl>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Host / Container</th><th>Adresse</th></tr></thead>
                <tbody>
                  <tr v-for="n in neighbors" :key="n.id">
                    <td><a :href="hostHref(n.node.host_id)">{{ n.node.label }}</a>
                      <span v-if="n.node.type === 'container'" class="muted small"> Container</span></td>
                    <td class="mono">{{ n.addresses }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <div class="card-body" v-else>
            <div>
              <h3>{{ selected.type === 'container' ? 'Container' : 'Host' }}</h3>
              <h1 style="font-size:18px; overflow-wrap:anywhere">{{ selected.type === 'container' ? selected.label : (selected.hostname || selected.label) }}</h1>
              <OsBadge :os="selected" />
            </div>
            <dl class="kv">
              <template v-if="selected.type === 'container'">
                <dt>Image</dt><dd class="mono">{{ selected.image || '–' }}</dd>
                <dt>Status</dt><dd><span class="badge" :class="stateClass(selected.state)">{{ selected.state || '–' }}</span></dd>
                <dt>Läuft auf</dt><dd><a v-if="parentNode" :href="hostHref(parentNode.host_id)">{{ parentNode.hostname || parentNode.label }}</a></dd>
              </template>
              <template v-if="detail">
                <dt>Kernel</dt><dd class="mono">{{ detail.kernel_release || '–' }}</dd>
                <dt v-if="detail.virtualization">Virtualisierung</dt><dd v-if="detail.virtualization">{{ detail.virtualization }}</dd>
                <dt>Zuletzt gesehen</dt><dd>{{ ago(detail.last_seen) }}</dd>
                <dt>Pakete</dt><dd>{{ detail.counts.packages }}</dd>
                <dt>Dienste</dt><dd>{{ detail.counts.services }}</dd>
                <dt>Ports</dt><dd>{{ detail.counts.ports }}</dd>
                <dt v-if="selected.type === 'host'">Container</dt><dd v-if="selected.type === 'host'">{{ detail.containers.filter(c => c.is_active).length }}</dd>
              </template>
            </dl>
            <div v-if="neighbors.length">
              <h3>Netze</h3>
              <table>
                <tbody>
                  <tr v-for="n in neighbors" :key="n.id">
                    <td class="mono">{{ n.addresses || '–' }}</td>
                    <td class="mono muted">{{ n.node.type === 'subnet' ? n.node.label : 'Host-Netz' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <a class="btn" :href="hostHref(selected.host_id)">Details öffnen →</a>
          </div>
        </aside>
      </div>
    </div>`,
  data() {
    return {
      settings: loadSettings(),
      filter: "",
      loading: true,
      error: null,
      isEmpty: false,
      selected: null,
      detail: null,
      neighbors: [],
      nodeCount: { host: 0, container: 0, subnet: 0 },
      legend: [],
    };
  },
  computed: {
    statsText() {
      const c = this.nodeCount;
      return `${plural(c.host, "Host", "Hosts")} · ${c.container} Container · ${plural(c.subnet, "Netz", "Netze")}`;
    },
    ownerLabel() {
      const owner = this.selected?.owner && this.cy?.getElementById(this.selected.owner);
      return owner && owner.length ? owner.data("hostname") || owner.data("label") : "–";
    },
    parentNode() {
      const p = this.selected?.parent_host && this.cy?.getElementById(this.selected.parent_host);
      return p && p.length ? p.data() : null;
    },
  },
  watch: {
    filter() { this.applyFilter(); },
  },
  mounted() {
    this.cy = cytoscape({
      container: this.$refs.canvas,
      style: graphStyle(),
      minZoom: 0.08,
      maxZoom: 3,
      boxSelectionEnabled: false,
    });
    this.$refs.canvas._cy = this.cy; // for debugging in the browser console and UI tests
    this.cy.on("tap", "node", (e) => this.select(e.target));
    this.cy.on("tap", (e) => { if (e.target === this.cy) this.clearSelection(); });
    this.cy.on("dbltap", "node[host_id]", (e) => { location.hash = this.hostHref(e.target.data("host_id")); });
    this.cy.on("mouseover", "edge", (e) => e.target.addClass("show-label"));
    this.cy.on("mouseout", "edge", (e) => { if (!e.target.hasClass("keep-label")) e.target.removeClass("show-label"); });
    this.cy.on("mouseover", "node", () => { this.$refs.canvas.style.cursor = "pointer"; });
    this.cy.on("mouseout", "node", () => { this.$refs.canvas.style.cursor = ""; });
    this.colorScheme = window.matchMedia("(prefers-color-scheme: dark)");
    this.onScheme = () => this.cy.style(graphStyle());
    this.colorScheme.addEventListener("change", this.onScheme);
    this.reload();
  },
  beforeUnmount() {
    this.colorScheme.removeEventListener("change", this.onScheme);
    this.cy.destroy();
  },
  methods: {
    ago,
    stateClass,
    hostHref(id) { return href(`/hosts/${id}`); },
    saveSettings() {
      try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(this.settings)); } catch { /* ignore */ }
    },
    async reload() {
      this.saveSettings();
      this.loading = true;
      this.error = null;
      this.clearSelection();
      try {
        const graph = await api("/map", { containers: this.settings.containers, ipv6: this.settings.ipv6 });
        this.render(graph);
      } catch (e) {
        this.error = `Karte konnte nicht geladen werden: ${e.message}`;
      } finally {
        this.loading = false;
      }
    },
    render(graph) {
      const counts = { host: 0, container: 0, subnet: 0 };
      const os = new Map();
      const nodes = graph.nodes.map((n) => {
        counts[n.type] = (counts[n.type] || 0) + 1;
        if (n.type !== "subnet") {
          const key = n.os_id || "unbekannt";
          os.set(key, (os.get(key) || 0) + 1);
        }
        const search = [n.label, n.hostname, n.os_pretty_name, n.os_id, n.image, n.name]
          .filter(Boolean).join(" ").toLowerCase();
        return {
          group: "nodes",
          data: {
            ...n,
            color: n.type === "subnet" ? cssVar("--subnet") : osColor(n.os_id),
            w: n.type === "subnet" ? Math.max(70, n.label.length * 6.8 + 20) : 30,
            search,
          },
        };
      });
      const edges = graph.edges.map((e) => ({ group: "edges", data: { ...e, label: e.addresses.join(", ") } }));
      this.nodeCount = counts;
      this.legend = [...os.entries()]
        .sort((a, b) => b[1] - a[1])
        .map(([id, count]) => ({ id, count, color: osColor(id === "unbekannt" ? null : id) }));
      this.isEmpty = nodes.length === 0;
      this.cy.batch(() => {
        this.cy.elements().remove();
        this.cy.add([...nodes, ...edges]);
      });
      this.relayout();
      this.applyFilter();
    },
    relayout() {
      this.saveSettings();
      if (!this.cy.elements().length) return;
      this.cy.layout(layoutOptions(this.settings.layout, this.cy)).run();
      this.fit();
    },
    fit() { this.cy.fit(undefined, 40); },
    applyFilter() {
      const f = this.filter.trim().toLowerCase();
      this.cy.batch(() => {
        this.cy.elements().removeClass("match");
        if (!this.selected) this.cy.elements().removeClass("faded");
        if (!f) return;
        const matched = this.cy.nodes().filter((n) => n.data("search").includes(f));
        matched.addClass("match");
        this.cy.elements().not(matched.closedNeighborhood()).addClass("faded");
      });
    },
    async select(node) {
      this.cy.batch(() => {
        this.cy.elements().removeClass("faded hl show-label keep-label");
        const hood = node.closedNeighborhood();
        this.cy.elements().not(hood).addClass("faded");
        hood.edges().addClass("hl show-label keep-label");
      });
      this.selected = node.data();
      this.neighbors = node.connectedEdges().map((e) => {
        const other = e.source().id() === node.id() ? e.target() : e.source();
        return { id: e.id(), node: other.data(), addresses: e.data("label") };
      }).sort((a, b) => String(a.node.label).localeCompare(String(b.node.label)));
      this.detail = null;
      const hostId = node.data("host_id");
      if (hostId) {
        try {
          const detail = await api(`/hosts/${hostId}`);
          if (this.selected?.host_id === hostId) this.detail = detail;
        } catch { /* panel shows map data only */ }
      }
    },
    clearSelection() {
      this.selected = null;
      this.detail = null;
      this.neighbors = [];
      if (this.cy) {
        this.cy.elements().removeClass("faded hl show-label keep-label").unselect();
        this.applyFilter();
      }
    },
  },
};


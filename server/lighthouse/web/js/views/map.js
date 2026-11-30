// Node map: subnets, hosts and containers as a graph (Cytoscape.js).

import cytoscape from "cytoscape";
import { api, isAdmin, send } from "../api.js";
import { Icon, iconUri } from "../icons.js";
import { href } from "../router.js";
import { ago, fmtDate, OsBadge, osColor, plural, stateClass } from "../util.js";

const SETTINGS_KEY = "lighthouse.map";
// legend starts collapsed on phones, where it would cover a good part of the map
const DEFAULTS = { containers: true, ipv6: false, devices: true, layout: "cose", legend: window.innerWidth > 700 };
const LAYOUTS = { cose: "Kräfte", concentric: "Ringe", breadthfirst: "Baum" };
const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
// well-known TCP ports, for the device panel
const PORT_NAMES = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 88: "Kerberos", 110: "POP3",
  111: "RPC", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
  515: "LPD", 548: "AFP", 554: "RTSP", 587: "SMTP", 631: "IPP", 636: "LDAPS", 873: "rsync", 993: "IMAPS",
  995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
  2375: "Docker", 2376: "Docker TLS", 3000: "HTTP", 3128: "Proxy", 3306: "MySQL", 3389: "RDP", 5000: "HTTP",
  5001: "HTTPS", 5060: "SIP", 5432: "PostgreSQL", 5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5985: "WinRM",
  5986: "WinRM", 6379: "Redis", 6443: "Kubernetes", 8000: "HTTP", 8006: "Proxmox", 8080: "HTTP", 8081: "HTTP",
  8086: "InfluxDB", 8123: "Home Assistant", 8443: "HTTPS", 8883: "MQTT TLS", 8888: "HTTP", 9000: "HTTP",
  9090: "Prometheus", 9100: "Drucker/JetDirect", 9200: "Elasticsearch", 9443: "HTTPS", 10000: "Webmin",
  10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ", 27017: "MongoDB", 32400: "Plex", 62078: "iOS",
};

// "?" node label: name (if any), IP and open ports, e.g. "printer\n10.0.0.5\n80 · 9100"
function deviceLabels(d) {
  const custom = d.named ? (d.custom ?? d.label) : null;
  const name = custom || (d.hostname ? d.hostname.split(".")[0] : null);
  const ports = (d.ports || []).slice(0, 5).join(" · ") + ((d.ports || []).length > 5 ? " …" : "");
  return {
    title: custom || d.hostname || d.address,
    label: [name, d.address, ports].filter(Boolean).join("\n"),
  };
}

function loadSettings() {
  try {
    return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}") };
  } catch {
    return { ...DEFAULTS };
  }
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function graphStyle() {
  const v = {
    fg: cssVar("--fg"), muted: cssVar("--muted"), accent: cssVar("--accent"), surface: cssVar("--surface"),
    border: cssVar("--border"), edge: cssVar("--map-edge"), subnet: cssVar("--map-subnet"),
    subnetBorder: cssVar("--map-subnet-border"), mono: cssVar("--mono"), sans: cssVar("--sans"),
    unknown: cssVar("--map-unknown"),
  };
  // label "chips" below the nodes
  const chip = {
    "text-background-color": v.surface,
    "text-background-opacity": 0.92,
    "text-background-padding": 3,
    "text-background-shape": "round-rectangle",
    "text-border-width": 1,
    "text-border-color": v.border,
    "text-border-opacity": 1,
  };
  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        "font-family": v.sans,
        "font-size": 11,
        color: v.fg,
        "text-valign": "bottom",
        "text-margin-y": 7,
        "min-zoomed-font-size": 6,
        ...chip,
        "background-color": v.surface,
        "background-fit": "none",
        "background-clip": "none",
        "border-color": "data(color)",
        "overlay-opacity": 0,
        "transition-property": "opacity, border-width, underlay-opacity, underlay-padding",
        "transition-duration": 180,
      },
    },
    {
      selector: "node[type='host']",
      style: {
        shape: "ellipse",
        width: 46,
        height: 46,
        "border-width": 2.5,
        "background-image": (n) => iconUri("server", n.data("color")),
        "background-width": 22,
        "background-height": 22,
        "font-size": 12,
        "font-weight": 600,
        "underlay-color": "data(color)",
        "underlay-opacity": 0.16,
        "underlay-padding": 6,
        "underlay-shape": "ellipse",
      },
    },
    {
      selector: "node[type='container']",
      style: {
        shape: "round-rectangle",
        "corner-radius": 8,
        width: 30,
        height: 30,
        "border-width": 1.5,
        "background-image": (n) => iconUri("container", n.data("color")),
        "background-width": 16,
        "background-height": 16,
        "font-size": 10,
        "text-margin-y": 5,
      },
    },
    {
      selector: "node[type='container'][state != 'running']",
      style: { "border-style": "dashed", opacity: 0.6 },
    },
    {
      // device found by a network scan, without agent: "?"
      selector: "node[type='device']",
      style: {
        shape: "ellipse",
        width: 32,
        height: 32,
        "border-width": 1.5,
        "border-style": "dashed",
        "border-color": v.unknown,
        "background-image": () => iconUri("question", v.unknown),
        "background-width": 20,
        "background-height": 20,
        "font-family": v.mono,
        "font-size": 10,
        "text-margin-y": 5,
        "text-wrap": "wrap",
        "text-max-width": 150,
      },
    },
    {
      selector: "node[type='device'][?named]",
      style: {
        "border-style": "solid", "border-color": v.muted, "font-family": v.sans,
        "background-image": () => iconUri("device", v.muted), "background-width": 16, "background-height": 16,
      },
    },
    {
      selector: "node[type='subnet']",
      style: {
        shape: "round-rectangle",
        "corner-radius": 15,
        width: "data(w)",
        height: 30,
        label: "data(label)",
        "text-valign": "center",
        "text-margin-y": 0,
        "text-margin-x": 9,
        "text-background-opacity": 0,
        "text-border-width": 0,
        "font-family": v.mono,
        "font-size": 11,
        "font-weight": 500,
        "background-color": v.subnet,
        "background-image": () => iconUri("network", v.muted),
        "background-width": 14,
        "background-height": 14,
        "background-position-x": 12,
        "border-width": 1,
        "border-color": v.subnetBorder,
      },
    },
    {
      selector: "node[type='subnet'][?local]",
      style: { "border-style": "dashed", height: 24, "corner-radius": 12, "font-size": 9.5, color: v.muted, "background-opacity": 0.6 },
    },
    {
      selector: "edge",
      style: {
        width: 1.6,
        "line-color": v.edge,
        "curve-style": "bezier",
        "line-cap": "round",
        "overlay-opacity": 0,
        "transition-property": "opacity, line-color, width",
        "transition-duration": 180,
      },
    },
    { selector: "edge[type='container']", style: { "line-style": "dashed", "line-dash-pattern": [3, 4] } },
    { selector: "edge[type='device']", style: { "line-style": "dotted", width: 1.3 } },
    {
      selector: "edge.show-label",
      style: {
        label: "data(label)",
        "font-family": v.mono,
        "font-size": 9.5,
        color: v.fg,
        ...chip,
        "text-background-padding": 2,
        "text-rotation": "autorotate",
        "min-zoomed-font-size": 6,
      },
    },
    { selector: ".dim", style: { opacity: 0.35 } },
    { selector: ".faded", style: { opacity: 0.1 } },
    {
      selector: "node.match",
      style: { "underlay-color": v.accent, "underlay-opacity": 0.3, "underlay-padding": 9, "border-color": v.accent },
    },
    {
      selector: "node:selected",
      style: {
        "border-color": v.accent, "border-width": 3,
        "underlay-color": v.accent, "underlay-opacity": 0.25, "underlay-padding": 10,
      },
    },
    // underlay ignores corner-radius: subnets get an outline instead
    {
      selector: "node[type='subnet']:selected, node[type='subnet'].match",
      style: {
        "border-width": 1.5, "border-color": v.accent, "background-color": cssVar("--accent-soft"), "underlay-opacity": 0,
        "outline-width": 4, "outline-color": v.accent, "outline-opacity": 0.22, "outline-offset": 1,
      },
    },
    {
      selector: "edge.hl",
      style: { "line-color": v.accent, width: 2.4, "line-style": "dashed", "line-dash-pattern": [7, 5] },
    },
  ];
}

function layoutOptions(name, cy, animate) {
  const anim = animate && !reducedMotion()
    ? { animate: "end", animationDuration: 550, animationEasing: "ease-in-out-cubic" }
    : { animate: false };
  if (name === "concentric") {
    return {
      name,
      ...anim,
      concentric: (n) => (n.data("type") === "subnet" ? (n.data("local") ? 2 : 3) : n.data("type") === "host" ? 2 : 1),
      levelWidth: () => 1,
      minNodeSpacing: 30,
      padding: 60,
    };
  }
  if (name === "breadthfirst") {
    const roots = cy.nodes("[type='subnet'][!local]");
    return {
      name,
      ...anim,
      directed: false,
      roots: roots.length ? roots : cy.nodes("[type='host']"),
      spacingFactor: 1.15,
      padding: 60,
    };
  }
  return {
    name: "cose",
    ...(anim.animate ? { ...anim, animate: "end" } : anim),
    randomize: true,
    nodeDimensionsIncludeLabels: true,
    nodeRepulsion: (n) => ({ subnet: 18000, host: 11000 })[n.data("type")] || 3500,
    idealEdgeLength: (e) => ({ container: 40, device: 70 })[e.data("type")] || (e.target().data("local") ? 55 : 115),
    edgeElasticity: (e) => (e.target().data("local") ? 200 : 100),
    gravity: 0.3,
    numIter: 2500,
    componentSpacing: 100,
    padding: 60,
  };
}

export default {
  components: { OsBadge, Icon },
  template: `
    <div class="map-layout">
      <div ref="canvas" class="map-canvas" :class="{ready: !loading}"></div>

      <div class="map-hud">
        <div class="glass hud-group">
          <label class="hud-search">
            <Icon name="search" :size="15" />
            <input type="search" v-model="filter" placeholder="In der Karte suchen …" aria-label="Knoten hervorheben">
          </label>
          <span class="hud-sep"></span>
          <button class="chip-toggle" :aria-pressed="settings.containers" @click="toggle('containers')">
            <Icon name="container" :size="14" /> Container
          </button>
          <button class="chip-toggle" :aria-pressed="settings.devices" @click="toggle('devices')"
                  title="Geräte ohne Agent aus dem Netzwerkscan">
            <Icon name="question" :size="14" /> Unbekannte
          </button>
          <button class="chip-toggle" :aria-pressed="settings.ipv6" @click="toggle('ipv6')">IPv6</button>
          <span class="hud-sep"></span>
          <div class="seg seg-sm" role="radiogroup" aria-label="Layout">
            <button v-for="(label, key) in layouts" :key="key" :class="{active: settings.layout === key}"
                    role="radio" :aria-checked="settings.layout === key" @click="setLayout(key)">{{ label }}</button>
          </div>
        </div>
        <div class="glass hud-stats" v-if="!loading && !isEmpty">
          <span><b>{{ nodeCount.host }}</b> {{ nodeCount.host === 1 ? 'Host' : 'Hosts' }}</span>
          <span><b>{{ nodeCount.container }}</b> Container</span>
          <span><b>{{ nodeCount.subnet }}</b> {{ nodeCount.subnet === 1 ? 'Netz' : 'Netze' }}</span>
          <span v-if="nodeCount.device" class="hud-unknown"><b>{{ nodeCount.device }}</b> unbekannt</span>
          <span v-if="filter.trim()" class="hud-match">{{ matchCount }} Treffer</span>
        </div>
      </div>

      <div class="glass map-zoom" :class="{shifted: !!selected}">
        <button class="ghost" @click="zoom(1.3)" title="Vergrößern" aria-label="Vergrößern"><Icon name="plus" /></button>
        <button class="ghost" @click="zoom(1 / 1.3)" title="Verkleinern" aria-label="Verkleinern"><Icon name="minus" /></button>
        <button class="ghost" @click="fit(true)" title="Einpassen" aria-label="Einpassen"><Icon name="fit" /></button>
        <button class="ghost" @click="relayout(true)" title="Neu anordnen" aria-label="Neu anordnen"><Icon name="shuffle" /></button>
      </div>

      <div v-if="loading" class="map-overlay"><span class="spinner"></span> Lade Karte …</div>
      <div v-else-if="error" class="map-overlay"><div class="error">{{ error }}</div></div>
      <div v-else-if="isEmpty" class="map-overlay">
        <div class="glass map-empty">
          <Icon name="server" :size="28" />
          <strong>Noch keine Hosts erfasst</strong>
          <span class="muted" v-if="admin">Unter <a href="#/hosts">Hosts → Host hinzufügen</a> den Installationsbefehl kopieren und auf einem Host ausführen.</span>
          <span class="muted" v-else>Sobald ein Admin Hosts hinzufügt, erscheinen sie hier.</span>
        </div>
      </div>

      <div class="glass map-legend" v-if="legend.length" :class="{collapsed: !settings.legend}">
        <button class="legend-head ghost" @click="toggle('legend', false)" :aria-expanded="settings.legend">
          <Icon name="layers" :size="14" /> Legende
        </button>
        <template v-if="settings.legend">
          <div class="legend-shapes">
            <span><span class="shape host"></span>Host</span>
            <span><span class="shape container"></span>Container</span>
            <span><span class="shape subnet"></span>Subnetz</span>
            <span><span class="shape subnet local"></span>Lokales Netz</span>
            <span v-if="nodeCount.device"><span class="shape device">?</span>Unbekanntes Gerät</span>
          </div>
          <div class="legend-os">
            <button v-for="o in legend" :key="o.id" class="os-chip" :class="{active: filter.trim().toLowerCase() === o.id}"
                    @click="filter = filter.trim().toLowerCase() === o.id ? '' : o.id" :title="'Nur ' + o.id + ' hervorheben'">
              <span class="dot" :style="{background: o.color}"></span>{{ o.id }}<span class="n">{{ o.count }}</span>
            </button>
          </div>
        </template>
      </div>

      <transition name="panel">
        <aside class="glass map-panel" v-if="selected" :key="selected.id">
          <button class="ghost close" @click="clearSelection" aria-label="Schließen"><Icon name="close" /></button>
          <div class="panel-head">
            <span class="panel-avatar" :style="{'--c': selected.type === 'subnet' ? 'var(--muted)' : selected.color}">
              <Icon :name="panelIcon" :size="20" />
            </span>
            <div style="min-width:0">
              <div class="panel-kind">{{ kindLabel }}</div>
              <h2 :class="{mono: selected.type === 'subnet'}">{{ panelTitle }}</h2>
            </div>
          </div>

          <template v-if="selected.type === 'subnet'">
            <div class="muted" v-if="selected.name">{{ selected.name }}</div>
            <div class="panel-stats">
              <div><b>IPv{{ selected.family }}</b><span>Familie</span></div>
              <div><b>{{ neighbors.length }}</b><span>Mitglieder</span></div>
              <div v-if="selected.vlan"><b>{{ selected.vlan }}</b><span>VLAN</span></div>
            </div>
            <dl class="kv" v-if="selected.local"><dt>Auf Host</dt><dd>{{ ownerLabel }}</dd></dl>
            <ul class="member-list">
              <li v-for="n in neighbors" :key="n.id">
                <span class="dot" :style="{background: n.node.color}"></span>
                <a v-if="n.node.host_id" :href="hostHref(n.node.host_id)">{{ n.node.label }}</a>
                <a v-else href="#" @click.prevent="selectById(n.node.id)">{{ n.node.label }}</a>
                <span v-if="n.node.type === 'container'" class="badge">Container</span>
                <span v-if="n.node.type === 'device'" class="badge warn">{{ n.node.named ? 'ohne Agent' : 'unbekannt' }}</span>
                <span class="mono muted addr">{{ n.addresses }}</span>
              </li>
            </ul>
          </template>

          <template v-else-if="selected.type === 'device'">
            <div class="panel-stats">
              <div><b>{{ selected.ports.length }}</b><span>offene Ports</span></div>
              <div><b>{{ ago(selected.last_seen) }}</b><span>zuletzt gesehen</span></div>
            </div>
            <dl class="kv">
              <dt>IP-Adresse</dt><dd class="mono">{{ selected.address }}</dd>
              <dt>MAC</dt><dd class="mono">{{ selected.mac || '–' }}</dd>
              <dt>DNS-Name</dt><dd class="mono">{{ selected.hostname || '–' }}</dd>
              <dt>Netz</dt><dd class="mono">{{ neighbors[0] ? neighbors[0].node.label : '–' }}</dd>
              <dt>Erstmals gesehen</dt><dd>{{ fmtDate(selected.first_seen) }}</dd>
              <dt>Gefunden von</dt><dd><a v-if="selected.seen_by_host_id" :href="hostHref(selected.seen_by_host_id)">{{ selected.seen_by || '–' }}</a><span v-else>–</span></dd>
            </dl>
            <div v-if="selected.ports.length">
              <div class="panel-section">Offene TCP-Ports</div>
              <div class="port-chips">
                <span v-for="p in selected.ports" :key="p" class="port-chip"><b>{{ p }}</b><span v-if="portName(p)">{{ portName(p) }}</span></span>
              </div>
            </div>
            <p v-else class="muted small" style="margin:0">Keine offenen Ports aus der Scan-Liste; das Gerät antwortet nur auf Ping oder ARP.</p>
            <form v-if="admin" class="device-form" @submit.prevent="saveDevice">
              <div class="panel-section">Bekanntes Gerät?</div>
              <div class="input-with-button">
                <input type="text" v-model="deviceLabel" placeholder="Name, z. B. Drucker 2. OG" maxlength="255">
                <button type="submit" :disabled="deviceBusy">Benennen</button>
              </div>
              <div class="form-actions">
                <button type="button" class="ghost" @click="hideDevice" :disabled="deviceBusy">Auf der Karte ausblenden</button>
              </div>
              <div v-if="deviceError" class="error" style="margin:0">{{ deviceError }}</div>
            </form>
            <p class="muted small" style="margin:0">Ein Server? Mit dem Agent (<a href="#/hosts">Hosts → Host hinzufügen</a>)
              erscheint er mit vollem Inventar statt als Fragezeichen.</p>
          </template>

          <template v-else>
            <OsBadge :os="selected" />
            <div class="panel-stats" v-if="detail">
              <div><b>{{ detail.counts.packages }}</b><span>Pakete</span></div>
              <div><b>{{ detail.counts.services }}</b><span>Dienste</span></div>
              <div><b>{{ detail.counts.ports }}</b><span>Ports</span></div>
              <div v-if="selected.type === 'host'"><b>{{ detail.containers.filter(c => c.is_active).length }}</b><span>Container</span></div>
            </div>
            <div class="panel-stats placeholder" v-else><div v-for="i in 3" :key="i"></div></div>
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
              </template>
            </dl>
            <div v-if="neighbors.length">
              <div class="panel-section">Netze</div>
              <ul class="member-list">
                <li v-for="n in neighbors" :key="n.id">
                  <span class="mono">{{ n.addresses || '–' }}</span>
                  <span class="mono muted addr">{{ n.node.type === 'subnet' ? n.node.label : 'Host-Netz' }}</span>
                </li>
              </ul>
            </div>
            <a class="btn primary-btn" :href="hostHref(selected.host_id)">Details öffnen →</a>
          </template>
        </aside>
      </transition>
    </div>`,
  data() {
    return {
      settings: loadSettings(),
      layouts: LAYOUTS,
      filter: "",
      matchCount: 0,
      loading: true,
      error: null,
      isEmpty: false,
      selected: null,
      detail: null,
      neighbors: [],
      nodeCount: { host: 0, container: 0, subnet: 0, device: 0 },
      legend: [],
      deviceLabel: "",
      deviceBusy: false,
      deviceError: null,
    };
  },
  computed: {
    admin() { return isAdmin(); },
    panelIcon() {
      const s = this.selected;
      if (s.type === "device") return s.named ? "device" : "question";
      return { subnet: "network", container: "container" }[s.type] || "server";
    },
    kindLabel() {
      const s = this.selected;
      if (s.type === "device") return s.named ? "Gerät ohne Agent" : "Unbekanntes Gerät";
      if (s.type === "subnet") return s.local ? "Lokales Netz" : "Subnetz";
      return s.type === "container" ? "Container" : "Host";
    },
    panelTitle() {
      const s = this.selected;
      if (s.type === "device") return s.title;
      return s.type === "host" ? (s.hostname || s.label) : s.label;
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
    filter() {
      if (this.selected) this.clearSelection(); // also re-applies the filter
      else this.applyFilter();
    },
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
    this.cy.on("mouseover", "node", (e) => {
      this.$refs.canvas.style.cursor = "pointer";
      if (this.selected || this.filter.trim()) return;
      // hover: bring the node and its neighbours forward
      this.cy.batch(() => this.cy.elements().not(e.target.closedNeighborhood()).addClass("dim"));
    });
    this.cy.on("mouseout", "node", () => {
      this.$refs.canvas.style.cursor = "";
      this.cy.elements().removeClass("dim");
    });
    this.onKey = (e) => {
      if (e.key !== "Escape") return;
      if (this.selected) this.clearSelection();
      else if (this.filter && document.activeElement?.closest(".hud-search")) this.filter = "";
    };
    window.addEventListener("keydown", this.onKey);
    this.colorScheme = window.matchMedia("(prefers-color-scheme: dark)");
    this.onScheme = () => this.cy.style(graphStyle());
    this.colorScheme.addEventListener("change", this.onScheme);
    this.reload();
  },
  beforeUnmount() {
    this.colorScheme.removeEventListener("change", this.onScheme);
    window.removeEventListener("keydown", this.onKey);
    cancelAnimationFrame(this.flowRaf);
    this.cy.destroy();
  },
  methods: {
    ago,
    fmtDate,
    stateClass,
    hostHref(id) { return href(`/hosts/${id}`); },
    portName(p) { return PORT_NAMES[p] || ""; },
    selectById(id) {
      const node = this.cy.getElementById(id);
      if (node.length) {
        this.cy.elements().unselect();
        node.select();
        this.select(node);
      }
    },
    async saveDevice() {
      const node = this.cy.getElementById(this.selected.id);
      this.deviceBusy = true;
      this.deviceError = null;
      try {
        const dev = await send("PATCH", `/devices/${this.selected.device_id}`, { label: this.deviceLabel });
        node.data({ ...deviceLabels({ ...node.data(), label: dev.label, named: !!dev.label, custom: dev.label }), named: !!dev.label });
        this.selected = { ...node.data() };
      } catch (e) {
        this.deviceError = e.message;
      } finally {
        this.deviceBusy = false;
      }
    },
    async hideDevice() {
      this.deviceBusy = true;
      this.deviceError = null;
      try {
        await send("PATCH", `/devices/${this.selected.device_id}`, { ignored: true });
        const node = this.cy.getElementById(this.selected.id);
        this.clearSelection();
        node.remove();
        this.nodeCount = { ...this.nodeCount, device: Math.max(0, this.nodeCount.device - 1) };
      } catch (e) {
        this.deviceError = e.message;
      } finally {
        this.deviceBusy = false;
      }
    },
    saveSettings() {
      try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(this.settings)); } catch { /* ignore */ }
    },
    toggle(key, reload = true) {
      this.settings[key] = !this.settings[key];
      this.saveSettings();
      if (reload) this.reload();
    },
    setLayout(key) {
      this.settings.layout = key;
      this.relayout(true);
    },
    async reload() {
      this.saveSettings();
      this.loading = true;
      this.error = null;
      this.clearSelection();
      try {
        const graph = await api("/map", {
          containers: this.settings.containers, ipv6: this.settings.ipv6, devices: this.settings.devices,
        });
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
        if (n.type !== "subnet" && n.type !== "device") {
          const key = n.os_id || "unbekannt";
          os.set(key, (os.get(key) || 0) + 1);
        }
        const search = [n.label, n.hostname, n.os_pretty_name, n.os_id, n.image, n.name, n.address, n.mac,
          n.type === "device" ? "unbekannt ?" : null]
          .filter(Boolean).join(" ").toLowerCase();
        const device = n.type === "device" ? deviceLabels(n) : {};
        return {
          group: "nodes",
          data: {
            ...n,
            ...device,
            color: n.type === "subnet" ? cssVar("--muted") : n.type === "device" ? cssVar("--map-unknown") : osColor(n.os_id),
            // room for the network icon on the left
            w: n.type === "subnet" ? Math.max(96, n.label.length * 7 + 46) : 30,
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
      // after Vue rendered the legend: fit() keeps clear of it
      this.$nextTick(() => {
        this.relayout(false);
        this.applyFilter();
      });
    },
    relayout(animate = false) {
      this.saveSettings();
      if (!this.cy.elements().length) return;
      const layout = this.cy.layout(layoutOptions(this.settings.layout, this.cy, animate));
      if (animate && !reducedMotion()) {
        layout.one("layoutstop", () => this.fit(true));
        layout.run();
      } else {
        layout.run();
        this.fit(false);
      }
    },
    // Like cy.fit(), but keeps clear of the floating toolbar, legend and panel and does not
    // blow up small graphs.
    fit(animate = false) {
      const eles = this.cy.elements();
      if (!eles.length) return;
      const box = this.$refs.canvas.getBoundingClientRect();
      const mobile = box.width < 700;
      const inset = {
        top: (this.$el.querySelector(".map-hud")?.offsetHeight || 0) + 30,
        bottom: (this.$el.querySelector(".map-legend")?.offsetHeight || 0) + 34,
        left: 40,
        right: this.selected && !mobile ? 400 : 70,
      };
      const w = Math.max(100, box.width - inset.left - inset.right);
      const h = Math.max(100, box.height - inset.top - inset.bottom);
      const bb = eles.boundingBox({ includeLabels: true });
      const zoom = Math.min(1.4, this.cy.maxZoom(), Math.max(this.cy.minZoom(), Math.min(w / (bb.w || 1), h / (bb.h || 1))));
      const pan = {
        x: inset.left + (w - bb.w * zoom) / 2 - bb.x1 * zoom,
        y: inset.top + (h - bb.h * zoom) / 2 - bb.y1 * zoom,
      };
      if (animate && !reducedMotion()) {
        this.cy.animate({ zoom, pan }, { duration: 350, easing: "ease-out-cubic" });
      } else {
        this.cy.viewport({ zoom, pan });
      }
    },
    zoom(factor) {
      const level = Math.min(this.cy.maxZoom(), Math.max(this.cy.minZoom(), this.cy.zoom() * factor));
      const box = this.$refs.canvas.getBoundingClientRect();
      this.cy.animate({ zoom: { level, renderedPosition: { x: box.width / 2, y: box.height / 2 } } },
        { duration: reducedMotion() ? 0 : 200, easing: "ease-out-cubic" });
    },
    applyFilter() {
      const f = this.filter.trim().toLowerCase();
      this.cy.batch(() => {
        this.cy.elements().removeClass("match dim");
        if (!this.selected) this.cy.elements().removeClass("faded");
        this.matchCount = 0;
        if (!f) return;
        const matched = this.cy.nodes().filter((n) => n.data("search").includes(f));
        this.matchCount = matched.length;
        matched.addClass("match");
        this.cy.elements().not(matched.closedNeighborhood()).addClass("faded");
      });
    },
    // "flowing" dashes on the edges of the selected node
    startFlow() {
      if (this.flowRaf || reducedMotion()) return;
      let offset = 0;
      const step = () => {
        const edges = this.cy.edges(".hl");
        if (!edges.length) { this.flowRaf = null; return; }
        offset = (offset + 0.5) % 1200;
        edges.style("line-dash-offset", -offset);
        this.flowRaf = requestAnimationFrame(step);
      };
      this.flowRaf = requestAnimationFrame(step);
    },
    async select(node) {
      this.cy.batch(() => {
        this.cy.elements().removeClass("faded hl show-label keep-label dim");
        const hood = node.closedNeighborhood();
        this.cy.elements().not(hood).addClass("faded");
        hood.edges().addClass("hl show-label keep-label");
      });
      this.startFlow();
      this.selected = node.data();
      this.deviceLabel = node.data("named") ? node.data("label") : "";
      this.deviceError = null;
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

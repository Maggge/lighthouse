// Formatting helpers and small shared components.

const dateFmt = new Intl.DateTimeFormat("de-AT", { dateStyle: "medium", timeStyle: "short" });

export function fmtDate(value) {
  if (!value) return "–";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : dateFmt.format(d);
}

export function ago(value) {
  if (!value) return "–";
  const sec = (Date.now() - new Date(value).getTime()) / 1000;
  if (sec < 90) return "gerade eben";
  const min = sec / 60;
  if (min < 90) return `vor ${Math.round(min)} Min.`;
  const h = min / 60;
  if (h < 36) return `vor ${Math.round(h)} Std.`;
  const days = h / 24;
  return `vor ${Math.round(days)} Tag${Math.round(days) === 1 ? "" : "en"}`;
}

export function plural(n, one, many) {
  return `${fmtNumber(n)} ${n === 1 ? one : many}`;
}

export function fmtNumber(n) {
  return n === null || n === undefined ? "–" : n.toLocaleString("de-AT");
}

// Colours per distribution (brand-like, readable on light and dark backgrounds)
const OS_COLORS = {
  debian: "#d70751",
  ubuntu: "#e95420",
  fedora: "#3c6eb4",
  rhel: "#cc0000",
  centos: "#9ccd2a",
  rocky: "#10b981",
  almalinux: "#0ea5e9",
  ol: "#c74634",
  alpine: "#0d597f",
  arch: "#1793d1",
  opensuse: "#73ba25",
  "opensuse-leap": "#73ba25",
  "opensuse-tumbleweed": "#73ba25",
  sles: "#30ba78",
  void: "#478061",
  gentoo: "#54487a",
  nixos: "#7ebae4",
  amzn: "#ff9900",
};
const FALLBACK = ["#8b5cf6", "#ec4899", "#14b8a6", "#f59e0b", "#6366f1", "#84cc16"];

export function osColor(osId) {
  if (!osId) return "#8a93a3";
  if (OS_COLORS[osId]) return OS_COLORS[osId];
  let h = 0;
  for (const c of osId) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return FALLBACK[h % FALLBACK.length];
}

export function hostTitle(h) {
  if (!h) return "";
  return h.kind === "container" ? (h.container_name || h.hostname || `#${h.id}`) : (h.hostname || `#${h.id}`);
}

export function osName(h) {
  return h?.os_pretty_name || [h?.os_id, h?.os_version_id].filter(Boolean).join(" ") || "unbekannt";
}

export function stateClass(state) {
  if (!state) return "";
  if (["running", "active", "up"].includes(state)) return "ok";
  if (["exited", "failed", "dead", "down"].includes(state)) return "danger";
  if (["paused", "restarting", "activating", "deactivating", "created"].includes(state)) return "warn";
  return "";
}

export const OsBadge = {
  props: { os: Object, short: Boolean },
  template: `<span class="os"><span class="dot" :style="{background: color}"></span>{{ label }}</span>`,
  computed: {
    color() { return osColor(this.os?.os_id); },
    label() {
      if (this.short) return [this.os?.os_id, this.os?.os_version_id].filter(Boolean).join(" ") || "unbekannt";
      return osName(this.os);
    },
  },
};

export const KindBadge = {
  props: { host: Object },
  template: `
    <span v-if="host.kind === 'container'" class="badge accent">{{ host.container_runtime || 'Container' }}{{ host.rootless ? ' · rootless' : '' }}</span>
    <span v-else class="badge">Host</span>`,
};

export const Pager = {
  props: { offset: Number, limit: Number, count: Number, total: { type: Number, default: null } },
  emits: ["page"],
  template: `
    <div class="pager" v-if="count || offset">
      <span v-if="total !== null">{{ from }}–{{ to }} von {{ fmt(total) }}</span>
      <span v-else>{{ from }}–{{ to }}</span>
      <button :disabled="offset === 0" @click="$emit('page', Math.max(0, offset - limit))">‹ Zurück</button>
      <button :disabled="!hasNext" @click="$emit('page', offset + limit)">Weiter ›</button>
    </div>`,
  computed: {
    from() { return this.count ? this.offset + 1 : 0; },
    to() { return this.offset + this.count; },
    hasNext() { return this.total !== null ? this.offset + this.count < this.total : this.count === this.limit; },
  },
  methods: { fmt: fmtNumber },
};

// ---------------------------------------------------------------- CVE severities

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "negligible", "unknown"];
export const SEVERITY_LABEL = {
  critical: "Kritisch",
  high: "Hoch",
  medium: "Mittel",
  low: "Niedrig",
  negligible: "Unwichtig",
  unknown: "Unbewertet",
};

export function severityLabel(s) {
  return SEVERITY_LABEL[s] || SEVERITY_LABEL.unknown;
}

export const SeverityBadge = {
  props: { severity: String, score: { type: Number, default: null } },
  template: `
    <span class="sev" :class="'sev-' + (severity || 'unknown')" :title="score !== null ? 'CVSS ' + score.toFixed(1) : null">
      {{ label }}<span v-if="score !== null" class="score">{{ score.toFixed(1) }}</span>
    </span>`,
  computed: { label() { return severityLabel(this.severity); } },
};

export const KevBadge = {
  template: `<span class="badge kev" title="Laut CISA-Katalog (Known Exploited Vulnerabilities) wird diese Lücke aktiv ausgenutzt">aktiv ausgenutzt</span>`,
};

/**
 * How a CVE finding looks in the package manager: Debian/Ubuntu/Alpine data is per source
 * package ("brotli"), installed are binary packages ("libbrotli1 1.0.9-2+b6").
 */
export function findingPackage(r) {
  const bins = r.binaries || [];
  const names = bins.map((b) => b.name);
  const versions = [...new Set(bins.map((b) => b.version))];
  return {
    names: names.length ? (names.length > 3 ? `${names.slice(0, 3).join(", ")} +${names.length - 3}` : names.join(", ")) : r.package,
    allNames: names.join(", "),
    source: names.length && names.some((n) => n !== r.package) ? r.package : null,
    installed: versions.length === 1 ? versions[0] : r.installed_version,
  };
}

// ---------------------------------------------------------------- update runs

export function runsChanged() {
  window.dispatchEvent(new Event("lighthouse:runs-changed"));
}

export const RUN_STATUS = {
  pending_approval: { label: "Freigabe nötig", cls: "warn" },
  scheduled: { label: "Geplant", cls: "accent" },
  running: { label: "Läuft", cls: "accent" },
  verifying: { label: "Wird geprüft", cls: "accent" },
  verified: { label: "Behoben", cls: "ok" },
  partial: { label: "Teilweise behoben", cls: "warn" },
  failed: { label: "Fehlgeschlagen", cls: "danger" },
  obsolete: { label: "Hinfällig", cls: "" },
  cancelled: { label: "Abgebrochen", cls: "" },
};

export const RunStatusBadge = {
  props: { status: String },
  template: `<span class="badge run-status" :class="[info.cls, 'run-' + status]"><span v-if="live" class="pulse"></span>{{ info.label }}</span>`,
  computed: {
    info() { return RUN_STATUS[this.status] || { label: this.status, cls: "" }; },
    live() { return this.status === "running" || this.status === "verifying"; },
  },
};

const weekdayFmt = new Intl.DateTimeFormat("de-AT", { weekday: "short", day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

/** "Di., 02.12., 22:00" - or "sofort" if due. */
export function fmtWhen(value, timeZone) {
  if (!value) return "–";
  const d = new Date(value);
  if (d.getTime() <= Date.now() + 60_000) return "sofort";
  try {
    return new Intl.DateTimeFormat("de-AT", { weekday: "short", day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", timeZone }).format(d);
  } catch {
    return weekdayFmt.format(d);
  }
}

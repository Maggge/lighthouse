// Network scan settings of a host (admins edit, everyone sees the last result).

import { api, isAdmin, send } from "../api.js";
import { ago, fmtDate, plural } from "../util.js";

function parsePorts(text) {
  const ports = new Set();
  for (const part of text.split(/[\s,;]+/).filter(Boolean)) {
    const m = part.match(/^(\d+)(?:-(\d+))?$/);
    if (!m) throw new Error(`„${part}“ ist kein Port`);
    const from = Number(m[1]);
    const to = Number(m[2] || m[1]);
    if (from < 1 || to > 65535 || to < from) throw new Error(`Ungültiger Bereich „${part}“`);
    if (to - from > 1000) throw new Error(`Bereich „${part}“ ist zu groß`);
    for (let p = from; p <= to; p++) ports.add(p);
  }
  return [...ports].sort((a, b) => a - b);
}

function formatPorts(ports) {
  // 8000,8001,8002 -> 8000-8002
  const out = [];
  for (let i = 0; i < ports.length; i++) {
    let j = i;
    while (j + 1 < ports.length && ports[j + 1] === ports[j] + 1) j++;
    out.push(j > i + 1 ? `${ports[i]}-${ports[j]}` : ports.slice(i, j + 1).join(", "));
    i = j;
  }
  return out.join(", ");
}

export default {
  props: { hostId: Number },
  template: `
    <div class="card card-body scan-settings user-form" v-if="cfg" style="margin-bottom:16px">
      <div style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap">
        <h3 style="margin:0">Netzwerkscan</h3>
        <label class="switch">
          <input type="checkbox" v-model="form.enabled" :disabled="!admin">
          {{ form.enabled ? 'aktiv' : 'aus' }}
        </label>
      </div>
      <p class="muted small" style="margin:0">
        Der Agent sucht in den Netzen dieses Hosts nach Geräten und offenen TCP-Ports. Geräte ohne Agent erscheinen
        auf der Nodemap als Fragezeichen.
      </p>

      <template v-if="form.enabled">
        <div class="form-grid">
          <div class="field">
            <span>Netze</span>
            <label class="check"><input type="radio" value="auto" v-model="form.subnetMode"> Eigene Netze des Hosts</label>
            <ul v-if="form.subnetMode === 'auto'" class="member-list" style="margin-left:22px">
              <li v-for="s in cfg.suggested" :key="s.cidr">
                <span class="mono">{{ s.cidr }}</span><span class="muted small">{{ s.interface }}</span>
                <span v-if="s.too_large" class="badge warn" title="Wird nicht gescannt. Kleinere Teilnetze als eigene Netze angeben.">zu groß</span>
              </li>
              <li v-if="!cfg.suggested.length" class="muted small">Keine IPv4-Netze bekannt (Docker-/VPN-Netze werden nie automatisch gescannt).</li>
            </ul>
            <label class="check"><input type="radio" value="custom" v-model="form.subnetMode"> Nur diese Netze</label>
            <textarea v-if="form.subnetMode === 'custom'" v-model="form.subnets" placeholder="192.168.10.0/24&#10;10.0.5.0/23"
                      :disabled="!admin" aria-label="Netze, eines pro Zeile"></textarea>
          </div>
          <div class="field">
            <span>Ports</span>
            <label class="check"><input type="radio" value="default" v-model="form.portMode"> Häufige Ports (SSH, HTTP(S), SMB, RDP, Datenbanken, Drucker …)</label>
            <label class="check"><input type="radio" value="custom" v-model="form.portMode"> Eigene Liste</label>
            <input v-if="form.portMode === 'custom'" type="text" v-model="form.ports" placeholder="22, 80, 443, 8000-8100"
                   :disabled="!admin" aria-label="Ports">
            <span class="muted small">Höchstens /22 (1024 Adressen) pro Netz, 4096 Adressen insgesamt.</span>
          </div>
        </div>
      </template>

      <div v-if="error" class="error" style="margin:0">{{ error }}</div>
      <div v-if="saved" class="notice" style="margin:0">
        Gespeichert. Gilt ab dem nächsten Lauf des Agents (täglich, sofort mit <code>systemctl start lighthouse-agent</code>).
      </div>
      <div class="form-actions" v-if="admin && dirty">
        <button class="primary" @click="save" :disabled="busy">Speichern</button>
        <button class="ghost" @click="reset" :disabled="busy">Verwerfen</button>
      </div>

      <div v-if="cfg.last_run_at" class="scan-result">
        <span class="muted">Letzter Scan {{ ago(cfg.last_run_at) }}<template v-if="cfg.last_duration_ms !== null"> · {{ seconds }}</template></span>
        <span v-if="summary">{{ (summary.subnets || []).join(', ') || '–' }}</span>
        <span v-if="summary">{{ plural(summary.devices || 0, 'Gerät', 'Geräte') }}<template v-if="summary.unknown">, davon
          <a href="#/map"><b>{{ summary.unknown }} unbekannt</b></a></template></span>
      </div>
      <div v-for="s in (summary && summary.skipped) || []" :key="s.cidr" class="muted small">
        <span class="badge warn">übersprungen</span> <span class="mono">{{ s.cidr }}</span>: {{ s.reason }}
      </div>
      <div class="muted small" v-if="cfg.updated_by">Zuletzt geändert {{ fmtDate(cfg.updated_at) }} von {{ cfg.updated_by }}</div>
    </div>`,
  data() {
    return { cfg: null, form: null, busy: false, error: null, saved: false };
  },
  computed: {
    admin() { return isAdmin(); },
    summary() { return this.cfg?.last_summary || null; },
    seconds() { return `${Math.round((this.cfg.last_duration_ms || 0) / 1000)} s`; },
    dirty() { return this.cfg && JSON.stringify(this.form) !== JSON.stringify(this.formFrom(this.cfg)); },
  },
  async created() {
    try {
      this.cfg = await api(`/hosts/${this.hostId}/network-scan`);
      this.reset();
    } catch (e) {
      this.error = e.message;
    }
  },
  methods: {
    ago, fmtDate, plural,
    formFrom(cfg) {
      return {
        enabled: cfg.enabled,
        subnetMode: cfg.subnets.length ? "custom" : "auto",
        subnets: cfg.subnets.join("\n"),
        portMode: cfg.ports.length ? "custom" : "default",
        ports: formatPorts(cfg.ports),
      };
    },
    reset() {
      this.form = this.formFrom(this.cfg);
      this.error = null;
    },
    async save() {
      this.error = null;
      this.saved = false;
      let body;
      try {
        body = {
          enabled: this.form.enabled,
          subnets: this.form.subnetMode === "custom" ? this.form.subnets.split(/[\s,;]+/).filter(Boolean) : [],
          ports: this.form.portMode === "custom" ? parsePorts(this.form.ports) : [],
        };
        if (body.enabled && this.form.subnetMode === "custom" && !body.subnets.length) throw new Error("Mindestens ein Netz angeben");
        if (body.enabled && this.form.portMode === "custom" && !body.ports.length) throw new Error("Mindestens einen Port angeben");
      } catch (e) {
        this.error = e.message;
        return;
      }
      this.busy = true;
      try {
        this.cfg = await send("PUT", `/hosts/${this.hostId}/network-scan`, body);
        this.reset();
        this.saved = true;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

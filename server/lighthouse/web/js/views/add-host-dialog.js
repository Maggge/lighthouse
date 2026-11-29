// "Host hinzufügen": creates an install token, shows the one-line install command and
// polls which hosts registered with it.

import { api, send } from "../api.js";
import { href } from "../router.js";
import { fmtDate, fmtNumber, plural } from "../util.js";

const POLL_MS = 2000;
const VALIDITY = { 1: "1 Stunde", 24: "24 Stunden", 168: "7 Tage" };

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  // plain http (not localhost): the Clipboard API is not available
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  const ok = document.execCommand("copy");
  area.remove();
  if (!ok) throw new Error("copy failed");
}

export default {
  emits: ["enrolled"],
  template: `
    <dialog ref="dialog" class="modal" @close="stop" aria-labelledby="add-host-title">
      <div class="modal-head">
        <h2 id="add-host-title">Host hinzufügen</h2>
        <button class="ghost icon" @click="close" aria-label="Schließen">✕</button>
      </div>
      <div class="modal-body">
        <p style="margin:0">
          Auf dem neuen Host ausführen. Der Befehl installiert den Agent, registriert den Host und
          startet den ersten Scan; danach wird täglich gescannt.
        </p>

        <div v-if="error" class="error" style="margin:0">{{ error }}</div>
        <div v-if="!token && !error" class="loading" style="padding:4px 0">Erzeuge Befehl …</div>

        <template v-if="token">
          <div class="cmd-row">
            <div class="seg" role="radiogroup" aria-label="Download mit">
              <button type="button" v-for="t in ['curl', 'wget']" :key="t" :class="{active: tool === t}"
                      @click="tool = t; copied = false">{{ t }}</button>
            </div>
            <span class="muted small">
              Gültig bis {{ fmtDate(token.expires_at) }}, für beliebig viele Hosts
            </span>
          </div>
          <div class="cmd" :class="{revoked: status.revoked || status.expired}">
            <code ref="cmd" @click="selectCommand">{{ command }}</code>
            <button class="primary copy" @click="copy" :disabled="status.revoked || status.expired">
              {{ copied ? 'Kopiert ✓' : 'Kopieren' }}
            </button>
          </div>
          <div v-if="status.revoked" class="muted small">Dieser Befehl ist gesperrt.</div>
          <div v-else-if="status.expired" class="muted small">Dieser Befehl ist abgelaufen.</div>
          <details class="muted small">
            <summary>Voraussetzungen und Hinweise</summary>
            <ul>
              <li>Linux mit systemd oder cron und <code>python3</code> ≥ 3.6, dazu <code>curl</code> oder <code>wget</code>.
                Getestet mit Debian/Ubuntu, RHEL/Rocky/Alma/Fedora, Arch und Alpine.</li>
              <li>Ohne <code>sudo</code> (als root): <code>| sh -s -- …</code> statt <code>| sudo sh -s -- …</code>.</li>
              <li>Der Befehl enthält ein zeitlich begrenztes Registrierungs-Token. Der Installer entfernt es nach dem
                ersten Scan aus der Konfiguration; danach meldet sich der Host mit seinem eigenen Token an.</li>
              <li>Erneut ausführen auf einem bereits registrierten Host aktualisiert nur den Agent.</li>
            </ul>
          </details>

          <div class="enroll-status">
            <h3>Status</h3>
            <ul class="enroll-list" aria-live="polite">
              <li v-for="h in status.hosts" :key="h.host_id" :class="{done: !!h.last_scan_at}">
                <span v-if="h.last_scan_at" class="state ok" aria-hidden="true">✓</span>
                <span v-else class="spinner" aria-hidden="true"></span>
                <div class="grow">
                  <a :href="hostHref(h.host_id)" @click="close"><strong>{{ h.hostname || ('Host ' + h.host_id) }}</strong></a>
                  <span v-if="!h.new" class="badge">bereits bekannt</span>
                  <div class="muted small" v-if="h.last_scan_at">
                    {{ h.new ? 'Registriert, Scan empfangen' : 'Agent aktualisiert, Scan empfangen' }}:
                    {{ h.os_pretty_name || 'unbekanntes OS' }} · {{ plural(h.package_count, 'Paket', 'Pakete') }}
                    <template v-if="h.container_count"> · {{ fmt(h.container_count) }} Container</template>
                  </div>
                  <div class="muted small" v-else>Registriert, erster Scan läuft …</div>
                </div>
              </li>
              <li v-if="status.rejected" class="rejected">
                <span class="state warn" aria-hidden="true">!</span>
                <div class="grow">
                  <a :href="hostHref(status.rejected.host_id)" @click="close"><strong>{{ status.rejected.hostname }}</strong></a>
                  ist bereits registriert, der Agent dort hat sein Token aber nicht mehr (z. B. neu installiert).
                  <div class="actions" v-if="!revokedHosts.includes(status.rejected.host_id)">
                    <button @click="revokeHostToken" :disabled="busy">Altes Token sperren</button>
                    <span class="muted small">und danach den Befehl auf dem Host erneut ausführen.</span>
                  </div>
                  <div class="actions" v-else>
                    <span class="badge ok">Token gesperrt</span>
                    <span class="muted small">Jetzt den Befehl auf dem Host erneut ausführen.</span>
                  </div>
                </div>
              </li>
              <li v-if="!status.hosts.length && !status.rejected" class="waiting">
                <span class="pulse" aria-hidden="true"></span>
                <span class="muted">Warte auf den ersten Host …</span>
              </li>
            </ul>
          </div>
        </template>
      </div>
      <div class="modal-foot">
        <label class="field inline" v-if="token">
          <span>Gültigkeit</span>
          <select v-model="validHours" @change="renew" :disabled="busy">
            <option v-for="(label, h) in validity" :key="h" :value="Number(h)">{{ label }}</option>
          </select>
        </label>
        <button v-if="token && !status.revoked && !status.expired" class="ghost" @click="revoke" :disabled="busy"
                title="Der Befehl funktioniert danach nicht mehr. Bereits registrierte Hosts bleiben.">Befehl sperren</button>
        <span class="spacer"></span>
        <button class="primary" @click="close">Fertig</button>
      </div>
    </dialog>`,
  data() {
    return {
      token: null, status: { hosts: [], rejected: null }, tool: "curl", copied: false,
      validHours: 24, validity: VALIDITY, error: null, busy: false, timer: null, seen: new Set(), revokedHosts: [],
    };
  },
  computed: {
    command() { return this.token?.commands[this.tool] || ""; },
  },
  unmounted() { this.stop(); },
  methods: {
    fmtDate, plural,
    fmt: fmtNumber,
    hostHref(id) { return href(`/hosts/${id}`); },
    async open() {
      this.$refs.dialog.showModal();
      await this.create();
    },
    close() { this.$refs.dialog.close(); },
    stop() {
      clearInterval(this.timer);
      this.timer = null;
    },
    async create() {
      this.stop();
      this.token = null;
      this.error = null;
      this.copied = false;
      this.seen = new Set();
      try {
        this.token = await send("POST", "/enrollment-tokens", { valid_hours: this.validHours });
        this.status = this.token;
        this.timer = setInterval(() => this.poll(), POLL_MS);
      } catch (e) {
        this.error = e.message;
      }
    },
    async renew() {
      // a fresh token with the new validity; the old one is revoked if nobody used it yet
      const old = this.token;
      if (old && !this.status.hosts.length && !this.status.rejected) {
        await send("DELETE", `/enrollment-tokens/${old.id}`).catch(() => {});
      }
      await this.create();
    },
    async poll() {
      if (!this.token) return;
      try {
        this.status = await api(`/enrollment-tokens/${this.token.id}`);
        // tell the page to refresh its list when a host arrives or finished its first scan
        const key = this.status.hosts.map((h) => `${h.host_id}:${!!h.last_scan_at}`).join(",");
        if (key && !this.seen.has(key)) {
          this.seen.add(key);
          this.$emit("enrolled");
        }
        if (this.status.revoked || this.status.expired) this.stop();
      } catch { /* keep polling; a 401 is handled globally */ }
    },
    async copy() {
      try {
        await copyText(this.command);
        this.copied = true;
        setTimeout(() => { this.copied = false; }, 2500);
      } catch {
        this.selectCommand();
        this.error = "Kopieren nicht möglich. Der Befehl ist markiert, mit Strg+C kopieren.";
      }
    },
    selectCommand() {
      const range = document.createRange();
      range.selectNodeContents(this.$refs.cmd);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    },
    async revoke() {
      this.busy = true;
      try {
        this.status = await send("DELETE", `/enrollment-tokens/${this.token.id}`);
        this.stop();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async revokeHostToken() {
      this.busy = true;
      try {
        await send("POST", `/hosts/${this.status.rejected.host_id}/revoke-token`);
        this.revokedHosts = [...this.revokedHosts, this.status.rejected.host_id];
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

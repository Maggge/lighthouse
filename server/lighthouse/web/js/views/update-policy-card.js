// Update policy of a host or container: webhook + variables, maintenance window, mode, threshold;
// current/last update run and manual start.

import { api, isAdmin, send } from "../api.js";
import { href } from "../router.js";
import { ago, fmtDate, fmtWhen, plural, RunStatusBadge, runsChanged, SEVERITY_LABEL } from "../util.js";

const MODES = [
  { key: "off", label: "Aus", hint: "Nur manuell über „Update auslösen“." },
  { key: "approval", label: "Mit Freigabe", hint: "Lighthouse plant Updates für das nächste Wartungsfenster, ein Admin gibt sie frei." },
  { key: "auto", label: "Automatisch", hint: "Lighthouse löst Updates im nächsten Wartungsfenster selbst aus." },
];

export default {
  components: { RunStatusBadge },
  props: { hostId: Number, kind: String },
  emits: ["changed"],
  template: `
    <div class="card card-body update-policy user-form" v-if="cfg" style="margin-bottom:16px">
      <div class="card-title-row">
        <h3 style="margin:0">Automatische Updates</h3>
        <div class="seg seg-sm" role="radiogroup" aria-label="Modus">
          <button type="button" v-for="m in modes" :key="m.key" :class="{active: form.mode === m.key}"
                  :disabled="!admin" @click="form.mode = m.key" role="radio" :aria-checked="form.mode === m.key">{{ m.label }}</button>
        </div>
      </div>
      <p class="muted small" style="margin:0">
        {{ modeHint }} Ausgelöst wird ein Webhook (z. B. GitLab-Pipeline oder AWX-Job); danach prüft ein Scan, ob die Lücken weg sind.
      </p>

      <div v-if="!webhooks.length" class="notice info" style="margin:0">
        Noch kein Update-Webhook angelegt.
        <a :href="updatesHref('webhooks')">Webhook anlegen</a> (z. B. für eine GitLab-Pipeline), dann hier auswählen.
      </div>

      <div class="form-grid">
        <label class="field">
          <span>Webhook</span>
          <select v-model="form.webhook_id" :disabled="!admin">
            <option :value="null">– keiner –</option>
            <option v-for="w in webhooks" :key="w.id" :value="w.id">{{ w.name }}</option>
          </select>
        </label>
        <label class="field" v-for="v in variables" :key="v.name">
          <span>{{ v.label || v.name }}<template v-if="v.required"> *</template></span>
          <input v-if="v.secret" type="password" v-model="form.variables[v.name]" :disabled="!admin" autocomplete="new-password"
                 :placeholder="secretSet(v.name) ? 'gespeichert – leer lassen zum Behalten' : (v.default || '')">
          <input v-else type="text" v-model="form.variables[v.name]" :disabled="!admin" :placeholder="v.default || ''">
        </label>
        <label class="field">
          <span>Wartungsfenster</span>
          <select v-model="form.window_id" :disabled="!admin">
            <option :value="null">Jederzeit (kein Fenster)</option>
            <option v-for="w in windows" :key="w.id" :value="w.id">{{ w.name }}</option>
          </select>
          <span class="muted small" v-if="nextWindowText">{{ nextWindowText }}</span>
        </label>
        <label class="field">
          <span>Automatisch ab Schwere</span>
          <select v-model="form.min_severity" :disabled="!admin">
            <option v-for="s in severities" :key="s" :value="s">{{ severityLabel[s] }}{{ s !== 'critical' ? ' oder höher' : '' }}</option>
          </select>
          <span class="muted small">Nur Lücken, für die es bereits einen Fix gibt.</span>
        </label>
      </div>
      <div class="check-row">
        <label class="check"><input type="checkbox" v-model="form.include_kev" :disabled="!admin"> Aktiv ausgenutzte Lücken (KEV) immer, egal welche Schwere</label>
        <label class="check"><input type="checkbox" v-model="form.kev_outside_window" :disabled="!admin || !form.window_id"> KEV-Lücken sofort, nicht erst im Wartungsfenster</label>
        <label class="check">Vorab-Scan <input type="number" min="0" max="1440" v-model.number="form.prescan_minutes" :disabled="!admin" style="width:76px"> Min. vor dem Fenster
          <span class="muted small">(erkennt händische Updates)</span></label>
      </div>

      <div v-if="error" class="error" style="margin:0">{{ error }}</div>
      <div v-if="notice" class="notice" style="margin:0">{{ notice }}</div>
      <div class="form-actions" v-if="admin && dirty">
        <button class="primary" @click="save" :disabled="busy">Speichern</button>
        <button class="ghost" @click="reset" :disabled="busy">Verwerfen</button>
      </div>

      <div v-if="cfg.webhook_id && !cfg.agent_poll" class="notice warn" style="margin:0">
        Der Agent ({{ cfg.agent_version || 'unbekannt' }}) kann noch nicht auf Anforderung scannen. Ein Update wird dann erst
        beim täglichen Scan geprüft. Agent auf ≥ 0.4.0 aktualisieren (Installationsbefehl erneut ausführen).
      </div>

      <div class="update-status">
        <div class="muted small">
          {{ plural(cfg.fixable, 'Lücke', 'Lücken') }} mit verfügbarem Fix<template v-if="cfg.mode !== 'off'">,
          davon {{ cfg.eligible }} nach dieser Richtlinie</template>.
        </div>
        <ul class="run-list" v-if="cfg.active.length || cfg.last">
          <li v-for="r in cfg.active" :key="r.id">
            <RunStatusBadge :status="r.status" />
            <a :href="runHref(r.id)">Update #{{ r.id }}</a>
            <span>{{ plural(r.items, 'Lücke', 'Lücken') }}</span>
            <span class="muted" v-if="r.status === 'scheduled' || r.status === 'pending_approval'">geplant {{ fmtWhen(r.planned_for, cfg.timezone) }}</span>
            <span class="muted" v-else-if="r.triggered_at">ausgelöst {{ ago(r.triggered_at) }}</span>
          </li>
          <li v-if="cfg.last" class="last-run">
            <RunStatusBadge :status="cfg.last.status" />
            <a :href="runHref(cfg.last.id)">Update #{{ cfg.last.id }}</a>
            <span class="muted">{{ ago(cfg.last.finished_at) }}</span>
            <span class="muted small" v-if="cfg.last.error">{{ cfg.last.error }}</span>
          </li>
        </ul>
        <div class="form-actions" v-if="admin">
          <button @click="start('now')" :disabled="busy || !cfg.webhook_id || !cfg.fixable || dirty"
                  title="Alle Lücken mit Fix sofort beheben lassen">Update jetzt auslösen</button>
          <button @click="start('window')" :disabled="busy || !cfg.webhook_id || !cfg.fixable || dirty || !cfg.window_id">Im nächsten Fenster</button>
          <span class="spacer"></span>
          <span class="muted small" v-if="cfg.scan_requested_at"><span class="pulse"></span> Scan angefordert {{ ago(cfg.scan_requested_at) }}</span>
          <button class="ghost" @click="requestScan" :disabled="busy || !cfg.agent_poll"
                  :title="kind === 'container' ? 'Der Agent des Hosts scannt bei der nächsten Abfrage (alle 5 Min.)' : 'Der Agent scannt bei der nächsten Abfrage (alle 5 Min.)'">Jetzt scannen</button>
        </div>
      </div>
      <div class="muted small" v-if="cfg.updated_by">Zuletzt geändert {{ fmtDate(cfg.updated_at) }} von {{ cfg.updated_by }}</div>
    </div>`,
  data() {
    return {
      cfg: null, form: null, webhooks: [], windows: [], busy: false, error: null, notice: null, timer: null,
      modes: MODES, severities: ["critical", "high", "medium", "low"], severityLabel: SEVERITY_LABEL,
    };
  },
  computed: {
    admin() { return isAdmin(); },
    modeHint() { return MODES.find((m) => m.key === this.form.mode)?.hint || ""; },
    webhook() { return this.webhooks.find((w) => w.id === this.form.webhook_id) || null; },
    variables() { return this.webhook ? this.webhook.variables : []; },
    window() { return this.windows.find((w) => w.id === this.form.window_id) || null; },
    nextWindowText() {
      if (!this.window) return this.form.window_id === null ? "Geplante Updates laufen sofort." : "";
      const next = this.window.upcoming[0];
      return next ? `Nächster Termin: ${fmtWhen(next.start, this.window.timezone)}` : "Kein Termin in den nächsten Tagen";
    },
    dirty() { return this.cfg && JSON.stringify(this.form) !== JSON.stringify(this.formFrom(this.cfg)); },
    live() {
      return this.cfg && (this.cfg.scan_requested_at || this.cfg.active.some((r) => r.status === "running" || r.status === "verifying"));
    },
  },
  watch: {
    live(on) { this.schedule(on); },
    "form.webhook_id"() {
      // fields of a different webhook
      for (const v of this.variables) if (!(v.name in this.form.variables)) this.form.variables[v.name] = "";
    },
  },
  async created() {
    try {
      [this.cfg, this.webhooks, this.windows] = await Promise.all([
        api(`/hosts/${this.hostId}/update-policy`), api("/update-webhooks"), api("/maintenance-windows"),
      ]);
      this.reset();
      this.schedule(this.live);
    } catch (e) {
      this.error = e.message;
    }
  },
  unmounted() { clearInterval(this.timer); },
  methods: {
    ago, fmtDate, fmtWhen, plural,
    updatesHref(tab) { return href("/updates", { tab }); },
    runHref(id) { return href(`/updates/${id}`); },
    secretSet(name) { return this.cfg.secret_set.includes(name) && this.cfg.webhook_id === this.form.webhook_id; },
    formFrom(cfg) {
      const w = this.webhooks.find((x) => x.id === cfg.webhook_id);
      const variables = {};
      for (const v of w ? w.variables : []) variables[v.name] = cfg.variables[v.name] ?? "";
      return {
        mode: cfg.mode, webhook_id: cfg.webhook_id, window_id: cfg.window_id, variables,
        min_severity: cfg.min_severity, include_kev: cfg.include_kev, kev_outside_window: cfg.kev_outside_window,
        prescan_minutes: cfg.prescan_minutes,
      };
    },
    reset() {
      this.form = this.formFrom(this.cfg);
      this.error = null;
    },
    schedule(on) {
      clearInterval(this.timer);
      this.timer = on ? setInterval(() => this.refresh(), 10_000) : null;
    },
    async refresh() {
      try {
        const cfg = await api(`/hosts/${this.hostId}/update-policy`);
        if (cfg.last?.id !== this.cfg.last?.id) this.$emit("changed");
        const wasDirty = this.dirty;
        this.cfg = cfg;
        if (!wasDirty) this.reset();
      } catch { /* keep the last state */ }
    },
    async save() {
      this.busy = true;
      this.error = this.notice = null;
      try {
        const variables = {};
        for (const v of this.variables) variables[v.name] = this.form.variables[v.name] || null;
        this.cfg = await send("PUT", `/hosts/${this.hostId}/update-policy`, { ...this.form, variables });
        this.reset();
        this.$emit("changed");
        runsChanged();
        const run = this.cfg.active.find((r) => r.status === "scheduled" || r.status === "pending_approval");
        this.notice = run ? `Gespeichert. Update #${run.id} ist geplant für ${fmtWhen(run.planned_for, this.cfg.timezone)}.` : "Gespeichert.";
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async start(when) {
      const text = when === "now"
        ? `Update für alle ${this.cfg.fixable} Lücken mit Fix jetzt auslösen?\n\nDer Webhook wird sofort aufgerufen.`
        : `Update für alle ${this.cfg.fixable} Lücken mit Fix im nächsten Wartungsfenster ausführen?`;
      if (!confirm(text)) return;
      this.busy = true;
      this.error = this.notice = null;
      try {
        const run = await send("POST", `/hosts/${this.hostId}/remediations`, { when });
        this.notice = `Update #${run.id} ${when === "now" ? "wird ausgelöst" : "ist geplant für " + fmtWhen(run.planned_for, run.timezone)}.`;
        await this.refresh();
        this.$emit("changed");
        runsChanged();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async requestScan() {
      this.busy = true;
      this.error = null;
      try {
        await send("POST", `/hosts/${this.hostId}/request-scan`);
        await this.refresh();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

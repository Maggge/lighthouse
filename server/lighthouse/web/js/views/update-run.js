// One update run: status, findings it should fix, log, request/response, actions.

import { api, isAdmin, send } from "../api.js";
import { href, route } from "../router.js";
import { ago, fmtDate, fmtWhen, KevBadge, RunStatusBadge, runsChanged, SeverityBadge } from "../util.js";

const ITEM_STATE = {
  open: { label: "offen", cls: "" },
  fixed: { label: "behoben", cls: "ok" },
  not_fixed: { label: "nicht behoben", cls: "danger" },
  obsolete: { label: "schon vorher behoben", cls: "" },
};

const STEPS = [
  { key: "planned", label: "Geplant" },
  { key: "triggered", label: "Ausgelöst" },
  { key: "callback", label: "Rückmeldung" },
  { key: "verified", label: "Geprüft" },
];

export default {
  components: { RunStatusBadge, SeverityBadge, KevBadge },
  template: `
    <div class="page">
      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="!run && !error" class="loading">Lade …</div>
      <template v-if="run">
        <div class="page-head">
          <div>
            <div class="muted small"><a href="#/updates">Updates</a> ›</div>
            <h1 style="display:flex; gap:10px; align-items:center; flex-wrap:wrap">Update #{{ run.id }}
              <RunStatusBadge :status="run.status" /></h1>
            <div class="muted">
              <a :href="hostHref(run.host_id)">{{ run.target }}</a> ·
              {{ run.reason === 'manual' ? 'manuell' : 'automatisch' }} geplant {{ ago(run.created_at) }}<template v-if="run.created_by"> von {{ run.created_by }}</template>
              <template v-if="run.webhook"> · Webhook {{ run.webhook }}</template>
            </div>
          </div>
          <div class="head-actions" v-if="admin">
            <button class="primary" v-if="run.status === 'pending_approval'" @click="act('approve')" :disabled="busy">Freigeben</button>
            <button v-if="retryable" @click="retry" :disabled="busy">Erneut versuchen</button>
            <button class="danger" v-if="active" @click="cancel" :disabled="busy">Abbrechen</button>
          </div>
        </div>
        <div v-if="notice" class="notice">{{ notice }}</div>

        <div class="run-banner card card-body" :class="'run-' + run.status">
          <template v-if="run.status === 'pending_approval'">
            <b>Wartet auf Freigabe.</b> Geplant für {{ when(run.planned_for) }}<template v-if="run.window_end"> (Fenster bis {{ when(run.window_end) }})</template>.
          </template>
          <template v-else-if="run.status === 'scheduled'">
            <b>Geplant für {{ when(run.planned_for) }}.</b>
            <template v-if="run.window_end"> Fenster bis {{ when(run.window_end) }}.</template>
            Wird die Lücke vorher anders behoben (z. B. händisch), entfällt der Lauf.
          </template>
          <template v-else-if="run.status === 'running'">
            <b>Webhook ausgelöst {{ ago(run.triggered_at) }}</b> – warte auf die Rückmeldung der Pipeline<template v-if="run.deadline_at"> (bis {{ when(run.deadline_at) }})</template>.
          </template>
          <template v-else-if="run.status === 'verifying'">
            <b>Warte auf den Prüf-Scan</b><template v-if="run.scan_requested_at"> (angefordert {{ ago(run.scan_requested_at) }})</template>.
            Der Agent fragt alle 5 Minuten nach.
          </template>
          <template v-else-if="run.status === 'verified'"><b>Alle Lücken behoben</b> – bestätigt durch Scan #{{ run.verified_scan_id }}.</template>
          <template v-else-if="run.status === 'partial'"><b>Teilweise behoben:</b> {{ run.fixed }} von {{ run.items }}.</template>
          <template v-else-if="run.status === 'obsolete'"><b>Hinfällig:</b> die Lücken waren schon vorher behoben.</template>
          <template v-else-if="run.status === 'failed'"><b>Fehlgeschlagen:</b> {{ run.error }}</template>
          <template v-else-if="run.status === 'cancelled'"><b>Abgebrochen.</b></template>
          <a v-if="run.external_url" :href="run.external_url" target="_blank" rel="noopener" style="margin-left:8px">Pipeline öffnen ↗</a>
        </div>

        <ol class="run-steps">
          <li v-for="s in steps" :key="s.key" :class="stepState(s.key)"><span class="dot"></span>{{ s.label }}
            <span class="muted small" v-if="stepTime(s.key)">{{ fmtDate(stepTime(s.key)) }}</span></li>
        </ol>

        <div class="card" style="margin-bottom:16px">
          <div class="table-wrap">
            <table>
              <thead><tr><th>Schwere</th><th>CVE</th><th>Paket</th><th>Installiert → Fix</th><th>Ergebnis</th></tr></thead>
              <tbody>
                <tr v-for="i in run.item_list" :key="i.cve_id + i.package">
                  <td><SeverityBadge :severity="i.severity" /></td>
                  <td class="nowrap"><a :href="cveHref(i.cve_id)" class="mono">{{ i.cve_id }}</a> <KevBadge v-if="i.kev" /></td>
                  <td class="mono">{{ i.package }}</td>
                  <td class="mono small">{{ i.installed_version }} → {{ i.fixed_version }}</td>
                  <td><span class="badge" :class="itemState(i.state).cls">{{ itemState(i.state).label }}</span>
                    <span class="mono small muted" v-if="i.result_version && i.state !== 'open'"> {{ i.result_version }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="run-grid">
          <div class="card card-body">
            <h3>Verlauf</h3>
            <ul class="run-log">
              <li v-for="(e, n) in run.events" :key="n" :class="'ev-' + e.kind">
                <span class="muted small nowrap" :title="fmtDate(e.at)">{{ fmtDate(e.at) }}</span>
                <span>{{ e.message }}<span class="muted small" v-if="e.user"> · {{ e.user }}</span></span>
              </li>
            </ul>
          </div>
          <div class="card card-body" v-if="run.request_excerpt || run.response_excerpt">
            <h3>Aufruf</h3>
            <pre class="snippet" v-if="run.request_excerpt">{{ run.request_excerpt }}</pre>
            <div class="muted small" v-if="run.http_status">Antwort: HTTP {{ run.http_status }}</div>
            <pre class="snippet" v-if="run.response_excerpt">{{ run.response_excerpt }}</pre>
            <div v-if="run.callback_message" class="small"><b>Meldung der Pipeline:</b> {{ run.callback_message }}</div>
          </div>
        </div>
      </template>
    </div>`,
  data() { return { run: null, error: null, notice: null, busy: false, timer: null, steps: STEPS }; },
  computed: {
    admin() { return isAdmin(); },
    active() { return ["pending_approval", "scheduled", "running", "verifying"].includes(this.run.status); },
    retryable() { return ["failed", "partial", "cancelled"].includes(this.run.status); },
  },
  async created() {
    await this.load();
    this.timer = setInterval(() => { if (this.run && this.active) this.load(); }, 5_000);
  },
  unmounted() {
    clearInterval(this.timer);
    document.title = "Lighthouse";
  },
  methods: {
    ago, fmtDate,
    when(v) { return fmtWhen(v, this.run.timezone); },
    hostHref(id) { return href(`/hosts/${id}`); },
    cveHref(id) { return href(`/vulns/${id}`); },
    itemState(s) { return ITEM_STATE[s] || { label: s, cls: "" }; },
    stepTime(key) {
      const r = this.run;
      return { planned: r.created_at, triggered: r.triggered_at, callback: r.callback_at, verified: r.status === "verified" || r.status === "partial" ? r.finished_at : null }[key];
    },
    stepState(key) {
      const r = this.run;
      const order = ["planned", "triggered", "callback", "verified"];
      const reached = { planned: true, triggered: !!r.triggered_at, callback: !!r.callback_at || r.status === "verifying",
        verified: ["verified", "partial"].includes(r.status) };
      if (key === "callback" && !r.uses_callback) return reached.verified ? "done skipped" : "skipped";
      if (reached[key]) return "done";
      const failed = ["failed", "cancelled", "obsolete"].includes(r.status);
      const prev = order[order.indexOf(key) - 1];
      if (prev && (reached[prev] || (prev === "callback" && !r.uses_callback && reached.triggered))) return failed ? "failed" : "current";
      return "";
    },
    async load() {
      try {
        this.run = await api(`/remediations/${route.params.id}`);
        document.title = `Update #${this.run.id} · Lighthouse`;
        this.error = null;
      } catch (e) {
        this.error = e.status === 404 ? "Update-Lauf nicht gefunden." : e.message;
      }
    },
    async act(action) {
      this.busy = true;
      this.notice = null;
      try {
        this.run = await send("POST", `/remediations/${this.run.id}/${action}`);
        runsChanged();
        if (action === "approve") this.notice = `Freigegeben – Ausführung ${this.when(this.run.planned_for)}.`;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    cancel() {
      const started = this.run.status === "running" || this.run.status === "verifying";
      if (!confirm(started ? "Lauf abbrechen? Eine bereits gestartete Pipeline läuft weiter; Lighthouse prüft dann nicht mehr."
        : "Geplanten Lauf abbrechen? Die Lücken werden danach nicht mehr automatisch eingeplant.")) return;
      this.act("cancel");
    },
    async retry() {
      const now = confirm("Sofort erneut auslösen?\n\nOK = jetzt, Abbrechen = im nächsten Wartungsfenster");
      this.busy = true;
      try {
        const run = await send("POST", `/remediations/${this.run.id}/retry`, { when: now ? "now" : "window" });
        location.hash = href(`/updates/${run.id}`);
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

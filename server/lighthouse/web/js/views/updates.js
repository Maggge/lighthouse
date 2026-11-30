// Automatic updates: runs, webhooks (templates for GitLab/AWX …), maintenance windows, notifications.

import { api, isAdmin, send } from "../api.js";
import { go, href, route } from "../router.js";
import { ago, fmtDate, fmtWhen, Pager, plural, RunStatusBadge, SeverityBadge } from "../util.js";

const TABS = [
  { key: "runs", label: "Läufe" },
  { key: "webhooks", label: "Webhooks" },
  { key: "windows", label: "Wartungsfenster" },
  { key: "notify", label: "Benachrichtigungen" },
];

// ------------------------------------------------------------------ webhook templates

const CALLBACK_VARS = {
  LH_CALLBACK_URL: "{{ callback.url }}",
  LH_CALLBACK_TOKEN: "{{ callback.token }}",
};

const PRESETS = {
  gitlab: {
    label: "GitLab-Pipeline",
    data: {
      name: "GitLab Patch-Pipeline",
      description: "Startet die Patch-Pipeline über einen Pipeline-Trigger-Token.",
      method: "POST",
      url: "https://gitlab.example.org/api/v4/projects/{{ vars.project_id }}/trigger/pipeline",
      headers: [],
      body_type: "json",
      body: JSON.stringify({
        token: "{{ vars.trigger_token }}",
        ref: "{{ vars.ref }}",
        variables: {
          LH_TARGET: "{{ target.name }}",
          LH_HOST: "{{ host.fqdn }}",
          LH_CONTAINER: "{{ container.name | text }}",
          LH_PACKAGES: "{{ packages | join }}",
          LH_CVES: "{{ cves | join }}",
          LH_TEST: "{{ test | text }}",
          ...CALLBACK_VARS,
        },
      }, null, 2),
      variables: [
        { name: "project_id", label: "GitLab-Projekt-ID", secret: false, required: true, default: null },
        { name: "trigger_token", label: "Pipeline-Trigger-Token", secret: true, required: true, default: null },
        { name: "ref", label: "Branch", secret: false, required: false, default: "main" },
      ],
    },
  },
  awx: {
    label: "AWX / Ansible Automation Platform",
    data: {
      name: "AWX Patch-Job",
      description: "Startet ein Job-Template, beschränkt auf den Host.",
      method: "POST",
      url: "https://awx.example.org/api/v2/job_templates/{{ vars.template_id }}/launch/",
      headers: [{ name: "Authorization", value: "Bearer ", secret: true }],
      body_type: "json",
      body: JSON.stringify({
        limit: "{{ host.fqdn }}",
        extra_vars: {
          lighthouse_target: "{{ target.name }}",
          lighthouse_container: "{{ container.name }}",
          lighthouse_packages: "{{ packages }}",
          lighthouse_cves: "{{ cves }}",
          lighthouse_test: "{{ test }}",
          lighthouse_callback_url: "{{ callback.url }}",
          lighthouse_callback_token: "{{ callback.token }}",
        },
      }, null, 2),
      variables: [{ name: "template_id", label: "Job-Template-ID", secret: false, required: true, default: null }],
    },
  },
  generic: {
    label: "Eigener Endpunkt (JSON)",
    data: {
      name: "Update-Hook",
      description: "",
      method: "POST",
      url: "https://automation.example.org/hooks/lighthouse",
      headers: [],
      body_type: "json",
      body: JSON.stringify({
        target: "{{ target }}", host: "{{ host }}", container: "{{ container }}", items: "{{ items }}",
        packages: "{{ packages }}", callback: "{{ callback }}", test: "{{ test }}",
      }, null, 2),
      variables: [],
    },
  },
};

const PLACEHOLDERS = [
  ["host.hostname / host.fqdn / host.ips", "Rechner, auf dem der Agent läuft (bei Containern der Host)"],
  ["container.name / .image / .runtime", "nur bei Containern, sonst leer"],
  ["target.name", "„web01“ bzw. „web01/app“"],
  ["packages", "zu aktualisierende Binärpakete (Liste), z. B. libssl3 openssl"],
  ["source_packages", "Quellpakete der Lücken"],
  ["cves", "CVE-IDs (Liste)"],
  ["items", "Liste aus cve, package, installed_version, fixed_version, severity, kev"],
  ["max_severity / kev", "höchste Schwere, ob eine Lücke aktiv ausgenutzt wird"],
  ["callback.url / callback.token", "Rückmeldung der Pipeline (siehe unten)"],
  ["remediation.id / remediation.url", "Nummer und Link des Laufs"],
  ["vars.NAME", "Variablen, deren Werte pro Host/Container gesetzt werden"],
  ["test", "true beim Testaufruf"],
];

const FILTER_HELP = "Ein Feld, das nur aus einem Platzhalter besteht, bekommt den echten Wert (z. B. eine Liste). "
  + "Filter machen Text daraus: | join (Leerzeichen), | csv, | lines, | json, | text. "
  + "GitLab erwartet bei variables nur Text, also z. B. {{ packages | join }}.";

const SNIPPET_GITLAB = `# .gitlab-ci.yml – Job der Patch-Pipeline
patch:
  rules:
    - if: $CI_PIPELINE_SOURCE == "trigger"
  script:
    - ansible-playbook -l "$LH_HOST" patch.yml -e "lh_packages='$LH_PACKAGES'"
  after_script:
    # Rückmeldung an Lighthouse: danach scannt der Agent und prüft den Fix
    - |
      [ -n "$LH_CALLBACK_URL" ] || exit 0
      [ "$CI_JOB_STATUS" = success ] && S=success || S=failed
      curl -fsS -X POST "$LH_CALLBACK_URL" \\
        -H "Authorization: Bearer $LH_CALLBACK_TOKEN" -H "Content-Type: application/json" \\
        -d "{\\"status\\": \\"$S\\", \\"url\\": \\"$CI_PIPELINE_URL\\"}"`;

const SNIPPET_ANSIBLE = `# am Ende des Playbooks (AWX: extra_vars aus dem Webhook)
- name: Lighthouse benachrichtigen
  hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.uri:
        url: "{{ lighthouse_callback_url }}"
        method: POST
        headers:
          Authorization: "Bearer {{ lighthouse_callback_token }}"
        body_format: json
        body:
          status: success
      when: lighthouse_callback_url | default('') | length > 0`;

const SNIPPET_CURL = `curl -X POST "$CALLBACK_URL" -H "Authorization: Bearer $CALLBACK_TOKEN" \\
  -H "Content-Type: application/json" -d '{"status": "success"}'
# status: "running" (optional, mit "url" zur Pipeline), "success" oder "failed" (+ "message")`;

function emptyWebhook() {
  return {
    id: null, name: "", description: "", method: "POST", url: "", headers: [], body_type: "json", body: "{}",
    variables: [], timeout_s: 30, verify_tls: true, use_callback: true, settle_minutes: 30, verify_deadline_minutes: 120,
  };
}

const DAYS = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"];

// ------------------------------------------------------------------ runs

const RunsTab = {
  components: { RunStatusBadge, SeverityBadge, Pager },
  template: `
    <div>
      <div class="tab-tools">
        <div class="seg seg-sm">
          <button v-for="f in filters" :key="f.key" :class="{active: status === f.key}" @click="setStatus(f.key)">{{ f.label }}</button>
        </div>
      </div>
      <div v-if="error" class="error" style="margin:12px">{{ error }}</div>
      <div v-if="loading && !rows.length" class="loading">Lade …</div>
      <div v-else-if="!rows.length" class="empty">
        Keine Läufe<template v-if="status !== 'all'"> in dieser Auswahl</template>.
        <div class="muted small" style="margin-top:6px">Updates werden pro Host/Container auf der Host-Seite unter „Automatische Updates“ eingerichtet.</div>
      </div>
      <div v-else class="table-wrap">
        <table>
          <thead><tr><th>#</th><th>Status</th><th>Ziel</th><th>Lücken</th><th>Webhook</th><th>Zeitpunkt</th><th>Ergebnis</th></tr></thead>
          <tbody>
            <tr v-for="r in rows" :key="r.id" class="clickable" @click="open(r.id)">
              <td class="mono"><a :href="runHref(r.id)" @click.stop>#{{ r.id }}</a></td>
              <td><RunStatusBadge :status="r.status" /><div class="muted small">{{ r.reason === 'manual' ? 'manuell' : 'automatisch' }}</div></td>
              <td><a :href="hostHref(r.host_id)" @click.stop>{{ r.target }}</a></td>
              <td class="nowrap"><SeverityBadge v-if="r.max_severity" :severity="r.max_severity" /> {{ r.items }}
                <span v-if="r.kev" class="badge kev" style="margin-left:4px">KEV</span></td>
              <td class="muted">{{ r.webhook || '–' }}</td>
              <td class="nowrap">
                <template v-if="r.status === 'scheduled' || r.status === 'pending_approval'">{{ fmtWhen(r.planned_for) }}</template>
                <template v-else-if="r.finished_at"><span :title="fmtDate(r.finished_at)">{{ ago(r.finished_at) }}</span></template>
                <template v-else-if="r.triggered_at">ausgelöst {{ ago(r.triggered_at) }}</template>
              </td>
              <td class="small">
                <span v-if="r.status === 'verified' || r.status === 'partial'">{{ r.fixed }} / {{ r.items }} behoben</span>
                <span v-else-if="r.error" class="muted">{{ short(r.error) }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pager :offset="offset" :limit="limit" :count="rows.length" :total="total" @page="(o) => { offset = o; load(); }" />
    </div>`,
  data() {
    return {
      rows: [], total: null, offset: 0, limit: 100, loading: false, error: null, timer: null,
      status: route.query.status || "open",
      filters: [
        { key: "open", label: "Offen" }, { key: "approval", label: "Freigabe nötig" },
        { key: "failed", label: "Fehlgeschlagen" }, { key: "all", label: "Alle" },
      ],
    };
  },
  created() {
    this.load();
    this.timer = setInterval(() => this.load(true), 15_000);
  },
  unmounted() { clearInterval(this.timer); },
  methods: {
    ago, fmtDate, fmtWhen,
    runHref(id) { return href(`/updates/${id}`); },
    hostHref(id) { return href(`/hosts/${id}`); },
    open(id) { go(`/updates/${id}`); },
    short(t) { return t.length > 90 ? `${t.slice(0, 90)}…` : t; },
    setStatus(s) {
      this.status = s;
      this.offset = 0;
      go("/updates", { tab: "runs", status: s === "open" ? null : s });
      this.load();
    },
    async load(quiet = false) {
      if (!quiet) this.loading = true;
      try {
        const params = { offset: this.offset, limit: this.limit };
        if (this.status !== "all") params.status = this.status;
        const { data, total } = await api("/remediations", params, { withTotal: true });
        this.rows = data;
        this.total = total;
        this.error = null;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
  },
};

// ------------------------------------------------------------------ webhooks

const WebhooksTab = {
  template: `
    <div class="card-body user-form">
      <div v-if="error" class="error" style="margin:0">{{ error }}</div>
      <div v-if="notice" class="notice" style="margin:0">{{ notice }}</div>

      <template v-if="!form">
        <div class="section-head">
          <p class="muted" style="margin:0">Ein Webhook beschreibt den HTTP-Aufruf, der ein Update startet. Werte, die pro Host
            unterschiedlich sind (Projekt-ID, Token …), werden als Variablen definiert und auf der Host-Seite gesetzt.</p>
          <div class="seg" v-if="admin">
            <button v-for="(p, key) in presets" :key="key" @click="create(key)">+ {{ p.label }}</button>
          </div>
        </div>
        <div v-if="!hooks.length && !loading" class="empty">Noch keine Webhooks.</div>
        <ul class="member-list hook-list">
          <li v-for="w in hooks" :key="w.id">
            <div class="grow">
              <a href="#" @click.prevent="edit(w)"><b>{{ w.name }}</b></a>
              <div class="mono small muted url">{{ w.method }} {{ w.url }}</div>
              <div class="muted small" v-if="w.description">{{ w.description }}</div>
            </div>
            <span class="badge" v-if="w.use_callback">mit Rückmeldung</span>
            <span class="muted small">{{ plural(w.used_by, 'Richtlinie', 'Richtlinien') }}</span>
          </li>
        </ul>
      </template>

      <form v-else class="user-form webhook-form" @submit.prevent="save">
        <h3>{{ form.id ? form.name : 'Neuer Webhook' }}</h3>
        <div class="form-grid">
          <label class="field"><span>Name</span><input v-model="form.name" required maxlength="128" :disabled="!admin"></label>
          <label class="field wide"><span>Beschreibung</span><input v-model="form.description" maxlength="1024" :disabled="!admin"></label>
        </div>
        <div class="url-row">
          <label class="field"><span>Methode</span>
            <select v-model="form.method" :disabled="!admin"><option v-for="m in ['POST', 'PUT', 'PATCH', 'GET']" :key="m">{{ m }}</option></select></label>
          <label class="field grow"><span>URL</span><input v-model="form.url" required class="mono" spellcheck="false" :disabled="!admin"></label>
        </div>

        <div class="field">
          <span>Header</span>
          <div class="rows">
            <div class="row" v-for="(h, i) in form.headers" :key="i">
              <input v-model="h.name" placeholder="Authorization" class="mono" style="max-width:200px" :disabled="!admin">
              <input v-model="h.value" :type="h.secret ? 'password' : 'text'" class="mono grow" autocomplete="new-password" :disabled="!admin"
                     :placeholder="h.secret && h.has_value ? 'gespeichert – leer lassen zum Behalten' : 'Wert'">
              <label class="check small"><input type="checkbox" v-model="h.secret" :disabled="!admin"> geheim</label>
              <button type="button" class="ghost" v-if="admin" @click="form.headers.splice(i, 1)" title="Entfernen">✕</button>
            </div>
            <button type="button" class="ghost add" v-if="admin" @click="form.headers.push({name: '', value: '', secret: false})">+ Header</button>
          </div>
        </div>

        <div class="field">
          <span>Body</span>
          <div class="seg seg-sm">
            <button type="button" v-for="t in bodyTypes" :key="t.key" :class="{active: form.body_type === t.key}"
                    :disabled="!admin" @click="form.body_type = t.key">{{ t.label }}</button>
          </div>
          <textarea v-if="form.body_type !== 'none'" v-model="form.body" class="mono code" rows="14" spellcheck="false" :disabled="!admin"></textarea>
          <span class="muted small">{{ filterHelp }}</span>
        </div>

        <details class="placeholder-help">
          <summary>Platzhalter</summary>
          <table class="small">
            <tr v-for="p in placeholders" :key="p[0]"><td class="mono nowrap">{{ wrap(p[0]) }}</td><td class="muted">{{ p[1] }}</td></tr>
          </table>
        </details>

        <div class="field">
          <span>Variablen pro Host/Container</span>
          <div class="rows">
            <div class="row" v-for="(v, i) in form.variables" :key="i">
              <input v-model="v.name" placeholder="project_id" class="mono" style="max-width:160px" :disabled="!admin">
              <input v-model="v.label" placeholder="Bezeichnung" class="grow" :disabled="!admin">
              <input v-model="v.default" placeholder="Standardwert" style="max-width:150px" :disabled="!admin || v.secret">
              <label class="check small"><input type="checkbox" v-model="v.required" :disabled="!admin"> Pflicht</label>
              <label class="check small"><input type="checkbox" v-model="v.secret" :disabled="!admin"> geheim</label>
              <button type="button" class="ghost" v-if="admin" @click="form.variables.splice(i, 1)" title="Entfernen">✕</button>
            </div>
            <button type="button" class="ghost add" v-if="admin"
                    @click="form.variables.push({name: '', label: '', secret: false, required: false, default: null})">+ Variable</button>
          </div>
          <span class="muted small" v-if="form.variables.length">Im Template als <code>{{ wrap('vars.' + (form.variables[0].name || 'name')) }}</code>.</span>
        </div>

        <div class="form-grid">
          <label class="field"><span>Timeout (s)</span><input type="number" min="1" max="120" v-model.number="form.timeout_s" :disabled="!admin"></label>
          <label class="field"><span>Frist für die Prüfung (Min.)</span><input type="number" min="5" max="10080" v-model.number="form.verify_deadline_minutes" :disabled="!admin">
            <span class="muted small">ohne Rückmeldung/Scan bis dahin: fehlgeschlagen</span></label>
          <label class="field" v-if="!form.use_callback"><span>Scan nach (Min.)</span><input type="number" min="0" max="1440" v-model.number="form.settle_minutes" :disabled="!admin">
            <span class="muted small">so lange braucht das Update ungefähr</span></label>
        </div>
        <div class="check-row">
          <label class="check"><input type="checkbox" v-model="form.use_callback" :disabled="!admin"> Pipeline meldet sich zurück (Callback, empfohlen)</label>
          <label class="check"><input type="checkbox" v-model="form.verify_tls" :disabled="!admin"> TLS-Zertifikat prüfen</label>
        </div>

        <details class="placeholder-help" v-if="form.use_callback" open>
          <summary>Rückmeldung einbauen</summary>
          <p class="muted small" style="margin:6px 0">Der Webhook übergibt <code>{{ wrap('callback.url') }}</code> und ein Einmal-Token
            <code>{{ wrap('callback.token') }}</code>. Am Ende ruft die Pipeline die URL auf; danach fordert Lighthouse einen Scan an und prüft den Fix.</p>
          <div class="seg seg-sm" style="margin-bottom:6px">
            <button type="button" v-for="(s, key) in snippets" :key="key" :class="{active: snippet === key}" @click="snippet = key">{{ s.label }}</button>
          </div>
          <pre class="snippet">{{ snippets[snippet].text }}</pre>
        </details>

        <div class="preview" v-if="form.id">
          <div class="row">
            <label class="field grow"><span>Vorschau für</span>
              <select v-model="previewHost"><option :value="null">Host wählen …</option>
                <option v-for="h in hosts" :key="h.id" :value="h.id">{{ hostLabel(h) }}</option></select></label>
            <button type="button" @click="preview" :disabled="!previewHost || busy">Vorschau</button>
            <button type="button" v-if="admin" @click="test" :disabled="!previewHost || busy" title="Sendet den Aufruf wirklich (mit test = true)">Test senden</button>
          </div>
          <div v-if="previewResult && previewResult.error" class="error" style="margin:0">{{ previewResult.error }}</div>
          <div v-for="w in (previewResult && previewResult.warnings) || []" :key="w" class="notice warn" style="margin:0">{{ w }}</div>
          <pre v-if="previewResult && previewResult.request" class="snippet">{{ previewResult.request }}</pre>
          <div v-if="previewResult && previewResult.status !== null && previewResult.status !== undefined" class="muted small">
            Antwort: HTTP {{ previewResult.status }}</div>
          <pre v-if="previewResult && previewResult.response" class="snippet">{{ previewResult.response }}</pre>
          <span class="muted small" v-if="form.id && dirty">Vorschau zeigt den gespeicherten Stand.</span>
        </div>

        <div class="form-actions">
          <button class="primary" type="submit" v-if="admin" :disabled="busy">Speichern</button>
          <button type="button" class="ghost" @click="close">{{ admin ? 'Abbrechen' : 'Schließen' }}</button>
          <span class="spacer"></span>
          <button type="button" class="danger" v-if="admin && form.id" @click="remove" :disabled="busy">Löschen</button>
        </div>
      </form>
    </div>`,
  data() {
    return {
      hooks: [], hosts: [], form: null, saved: null, loading: true, busy: false, error: null, notice: null,
      presets: PRESETS, placeholders: PLACEHOLDERS, filterHelp: FILTER_HELP,
      bodyTypes: [{ key: "json", label: "JSON" }, { key: "form", label: "Formular" }, { key: "none", label: "ohne" }],
      snippets: { gitlab: { label: "GitLab CI", text: SNIPPET_GITLAB }, ansible: { label: "Ansible", text: SNIPPET_ANSIBLE },
        curl: { label: "curl", text: SNIPPET_CURL } },
      snippet: "gitlab", previewHost: null, previewResult: null,
    };
  },
  computed: {
    admin() { return isAdmin(); },
    dirty() { return JSON.stringify(this.form) !== this.saved; },
  },
  async created() {
    await this.load();
    const id = Number(route.query.id);
    const hook = this.hooks.find((w) => w.id === id);
    if (hook) this.edit(hook);
    api("/hosts", { limit: 1000 }).then((h) => { this.hosts = h; }).catch(() => {});
  },
  methods: {
    plural,
    wrap(name) { return `{{ ${name} }}`; },
    hostLabel(h) { return h.kind === "container" ? `${h.container_name} (Container)` : h.hostname; },
    async load() {
      this.loading = true;
      try {
        this.hooks = await api("/update-webhooks");
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    create(preset) {
      this.form = { ...emptyWebhook(), ...JSON.parse(JSON.stringify(PRESETS[preset].data)) };
      this.snippet = preset === "awx" ? "ansible" : preset === "generic" ? "curl" : "gitlab";
      this.saved = null;
      this.error = this.notice = this.previewResult = null;
    },
    edit(w) {
      this.form = JSON.parse(JSON.stringify({ ...w, headers: w.headers.map((h) => ({ ...h, value: h.value ?? "" })) }));
      this.saved = JSON.stringify(this.form);
      this.error = this.notice = this.previewResult = null;
      go("/updates", { tab: "webhooks", id: w.id });
    },
    close() {
      this.form = null;
      go("/updates", { tab: "webhooks" });
    },
    async save() {
      this.busy = true;
      this.error = this.notice = null;
      try {
        const body = {
          ...this.form,
          headers: this.form.headers.filter((h) => h.name).map((h) => ({ name: h.name.trim(), value: h.value || null, secret: h.secret })),
          variables: this.form.variables.filter((v) => v.name).map((v) => ({ ...v, name: v.name.trim(), default: v.default || null })),
        };
        const saved = this.form.id ? await send("PUT", `/update-webhooks/${this.form.id}`, body)
          : await send("POST", "/update-webhooks", body);
        await this.load();
        this.edit(saved);
        this.notice = "Gespeichert.";
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async remove() {
      if (!confirm(`Webhook „${this.form.name}“ löschen?`)) return;
      this.busy = true;
      try {
        await send("DELETE", `/update-webhooks/${this.form.id}`);
        this.close();
        await this.load();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async preview() {
      this.busy = true;
      try {
        this.previewResult = await send("POST", `/update-webhooks/${this.form.id}/preview`, { host_id: this.previewHost });
      } catch (e) {
        this.previewResult = { error: e.message };
      } finally {
        this.busy = false;
      }
    },
    async test() {
      if (!confirm("Den Webhook jetzt wirklich aufrufen?\n\nDie Pipeline bekommt test = true und kein Callback-Token, "
        + "startet aber trotzdem, wenn sie test nicht auswertet.")) return;
      this.busy = true;
      try {
        this.previewResult = await send("POST", `/update-webhooks/${this.form.id}/test`, { host_id: this.previewHost });
      } catch (e) {
        this.previewResult = { error: e.message };
      } finally {
        this.busy = false;
      }
    },
  },
};

// ------------------------------------------------------------------ maintenance windows

function emptyWindow() {
  return { id: null, name: "", description: "", timezone: "Europe/Vienna", slots: [{ days: [1, 3], start: "22:00", end: "02:00" }] };
}

const WindowsTab = {
  template: `
    <div class="card-body user-form">
      <div v-if="error" class="error" style="margin:0">{{ error }}</div>
      <template v-if="!form">
        <div class="section-head">
          <p class="muted" style="margin:0">Automatische Updates laufen nur in diesen Zeiträumen. Ein Zeitraum darf über Mitternacht gehen.</p>
          <button v-if="admin" @click="create">+ Wartungsfenster</button>
        </div>
        <div v-if="!windows.length && !loading" class="empty">Noch keine Wartungsfenster. Ohne Fenster laufen geplante Updates sofort.</div>
        <ul class="member-list">
          <li v-for="w in windows" :key="w.id">
            <div class="grow">
              <a href="#" @click.prevent="edit(w)"><b>{{ w.name }}</b></a>
              <div class="small">{{ describe(w) }}</div>
              <div class="muted small" v-if="w.upcoming.length">Nächster Termin: {{ fmtWhen(w.upcoming[0].start, w.timezone) }}</div>
            </div>
            <span class="muted small">{{ plural(w.used_by, 'Richtlinie', 'Richtlinien') }}</span>
          </li>
        </ul>
      </template>
      <form v-else class="user-form" @submit.prevent="save">
        <h3>{{ form.id ? form.name : 'Neues Wartungsfenster' }}</h3>
        <div class="form-grid">
          <label class="field"><span>Name</span><input v-model="form.name" required maxlength="128" placeholder="Patch-Nacht Di/Do" :disabled="!admin"></label>
          <label class="field"><span>Zeitzone</span><input v-model="form.timezone" list="timezones" :disabled="!admin"></label>
          <label class="field wide"><span>Beschreibung</span><input v-model="form.description" maxlength="1024" :disabled="!admin"></label>
        </div>
        <datalist id="timezones"><option v-for="z in zones" :key="z" :value="z"></option></datalist>
        <div class="field">
          <span>Zeiträume</span>
          <div class="rows">
            <div class="row slot" v-for="(s, i) in form.slots" :key="i">
              <div class="days">
                <label v-for="(d, n) in days" :key="n" class="day" :class="{on: s.days.includes(n)}">
                  <input type="checkbox" :checked="s.days.includes(n)" @change="toggleDay(s, n)" :disabled="!admin">{{ d }}</label>
              </div>
              <input type="time" v-model="s.start" required :disabled="!admin"> –
              <input type="time" v-model="s.end" required :disabled="!admin">
              <span class="muted small" v-if="s.end && s.start && s.end <= s.start">bis zum Folgetag</span>
              <button type="button" class="ghost" v-if="admin && form.slots.length > 1" @click="form.slots.splice(i, 1)" title="Entfernen">✕</button>
            </div>
            <button type="button" class="ghost add" v-if="admin" @click="form.slots.push({days: [5], start: '06:00', end: '10:00'})">+ Zeitraum</button>
          </div>
        </div>
        <div class="field" v-if="upcoming.length">
          <span>Nächste Termine</span>
          <ul class="upcoming"><li v-for="u in upcoming" :key="u.start">{{ fmtRange(u) }}</li></ul>
        </div>
        <div class="form-actions">
          <button class="primary" type="submit" v-if="admin" :disabled="busy">Speichern</button>
          <button type="button" class="ghost" @click="form = null">{{ admin ? 'Abbrechen' : 'Schließen' }}</button>
          <span class="spacer"></span>
          <button type="button" class="danger" v-if="admin && form.id" @click="remove" :disabled="busy">Löschen</button>
        </div>
      </form>
    </div>`,
  data() {
    return {
      windows: [], form: null, upcoming: [], loading: true, busy: false, error: null, days: DAYS, timer: null,
      zones: typeof Intl.supportedValuesOf === "function" ? Intl.supportedValuesOf("timeZone") : ["Europe/Vienna", "UTC"],
    };
  },
  computed: { admin() { return isAdmin(); } },
  watch: {
    form: {
      deep: true,
      handler() {
        clearTimeout(this.timer);
        if (this.form && this.admin) this.timer = setTimeout(() => this.previewUpcoming(), 300);
      },
    },
  },
  created() { this.load(); },
  methods: {
    fmtWhen, plural,
    async load() {
      this.loading = true;
      try { this.windows = await api("/maintenance-windows"); } catch (e) { this.error = e.message; } finally { this.loading = false; }
    },
    describe(w) {
      return w.slots.map((s) => `${s.days.map((d) => DAYS[d]).join(", ")} ${s.start}–${s.end}`).join(" · ") + ` (${w.timezone})`;
    },
    fmtRange(u) {
      const end = new Intl.DateTimeFormat("de-AT", { hour: "2-digit", minute: "2-digit", timeZone: this.form.timezone }).format(new Date(u.end));
      return `${fmtWhen(u.start, this.form.timezone)} – ${end}`;
    },
    toggleDay(slot, n) {
      slot.days = slot.days.includes(n) ? slot.days.filter((d) => d !== n) : [...slot.days, n].sort();
    },
    create() {
      this.form = emptyWindow();
      this.upcoming = [];
      this.error = null;
    },
    edit(w) {
      this.form = JSON.parse(JSON.stringify(w));
      this.upcoming = w.upcoming;
      this.error = null;
    },
    async previewUpcoming() {
      try {
        this.upcoming = await send("POST", "/maintenance-windows/preview", { ...this.form, name: this.form.name || "x" });
        this.error = null;
      } catch (e) {
        this.upcoming = [];
        this.error = e.message;
      }
    },
    async save() {
      this.busy = true;
      this.error = null;
      try {
        const body = { name: this.form.name, description: this.form.description, timezone: this.form.timezone, slots: this.form.slots };
        if (this.form.id) await send("PUT", `/maintenance-windows/${this.form.id}`, body);
        else await send("POST", "/maintenance-windows", body);
        this.form = null;
        await this.load();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async remove() {
      if (!confirm(`Wartungsfenster „${this.form.name}“ löschen?`)) return;
      try {
        await send("DELETE", `/maintenance-windows/${this.form.id}`);
        this.form = null;
        await this.load();
      } catch (e) {
        this.error = e.message;
      }
    },
  },
};

// ------------------------------------------------------------------ notifications

const NotifyTab = {
  template: `
    <div class="card-body user-form" v-if="cfg">
      <p class="muted" style="margin:0">Wird ein Update geplant, das Lücken ab der gewählten Schwelle enthält, geht sofort eine
        Mail mit dem geplanten Zeitpunkt an diese Adressen (auch wenn es noch auf Freigabe wartet).</p>
      <div v-if="!cfg.smtp_configured" class="notice warn" style="margin:0">
        Kein Mailserver konfiguriert: <code>LIGHTHOUSE_SMTP_HOST</code> (und ggf. <code>_PORT</code>, <code>_USER</code>,
        <code>_PASSWORD</code>, <code>LIGHTHOUSE_MAIL_FROM</code>) setzen und Server und Worker neu starten.
      </div>
      <div v-if="error" class="error" style="margin:0">{{ error }}</div>
      <div v-if="notice" class="notice" style="margin:0">{{ notice }}</div>
      <label class="check"><input type="checkbox" v-model="form.enabled" :disabled="!admin"> Benachrichtigungen aktiv</label>
      <div class="form-grid">
        <label class="field wide"><span>Empfänger (eine Adresse pro Zeile)</span>
          <textarea v-model="form.recipients" rows="4" placeholder="security@firma.at" :disabled="!admin"></textarea></label>
        <label class="field"><span>Mail bei geplantem Update ab</span>
          <select v-model="form.planned_threshold" :disabled="!admin">
            <option v-for="(label, key) in cfg.thresholds" :key="key" :value="key">{{ label }}</option>
          </select>
          <span class="muted small">Absender: {{ cfg.mail_from }}</span></label>
      </div>
      <div class="form-actions" v-if="admin">
        <button class="primary" @click="save" :disabled="busy || !dirty">Speichern</button>
        <button @click="test" :disabled="busy || dirty || !cfg.recipients.length || !cfg.smtp_configured">Testmail senden</button>
      </div>
    </div>`,
  data() { return { cfg: null, form: null, busy: false, error: null, notice: null }; },
  computed: {
    admin() { return isAdmin(); },
    dirty() { return this.cfg && JSON.stringify(this.form) !== JSON.stringify(this.formFrom(this.cfg)); },
  },
  async created() {
    try {
      this.cfg = await api("/notifications");
      this.form = this.formFrom(this.cfg);
    } catch (e) {
      this.error = e.message;
    }
  },
  methods: {
    formFrom(c) { return { enabled: c.enabled, recipients: c.recipients.join("\n"), planned_threshold: c.planned_threshold }; },
    async save() {
      this.busy = true;
      this.error = this.notice = null;
      try {
        this.cfg = await send("PUT", "/notifications", {
          ...this.form, recipients: this.form.recipients.split(/[\s,;]+/).filter(Boolean),
        });
        this.form = this.formFrom(this.cfg);
        this.notice = "Gespeichert.";
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
    async test() {
      this.busy = true;
      this.error = this.notice = null;
      try {
        const r = await send("POST", "/notifications/test");
        this.notice = `Testmail an ${r.sent_to.join(", ")} gesendet.`;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

// ------------------------------------------------------------------ page

export default {
  components: { RunsTab, WebhooksTab, WindowsTab, NotifyTab },
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Updates</h1>
          <div class="muted">Lighthouse stößt Updates über Webhooks an (GitLab, AWX …), plant sie in Wartungsfenstern und prüft danach per Scan, ob die Lücken behoben sind.</div>
        </div>
      </div>
      <div class="card">
        <div class="tabs" role="tablist">
          <button v-for="t in tabs" :key="t.key" :class="{active: t.key === tab}" @click="select(t.key)" role="tab">{{ t.label }}</button>
        </div>
        <component :is="component" :key="tab" />
      </div>
    </div>`,
  data() { return { tabs: TABS }; },
  computed: {
    tab() { return TABS.some((t) => t.key === route.query.tab) ? route.query.tab : "runs"; },
    component() { return { runs: RunsTab, webhooks: WebhooksTab, windows: WindowsTab, notify: NotifyTab }[this.tab]; },
  },
  created() { document.title = "Updates · Lighthouse"; },
  unmounted() { document.title = "Lighthouse"; },
  methods: {
    select(key) { go("/updates", { tab: key === "runs" ? null : key }); },
  },
};

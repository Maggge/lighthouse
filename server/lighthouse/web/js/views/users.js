// User management (admins only).

import { api, send, session } from "../api.js";
import { ago, fmtDate } from "../util.js";

const ROLES = { admin: "Admin", viewer: "Leser" };
const SOURCES = { local: "Lokal", entra: "Microsoft Entra" };

function randomPassword() {
  // 16 characters without look-alikes (0/O, 1/l/I)
  const chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => chars[b % chars.length]).join("");
}

function emptyForm() {
  return { auth_source: "local", username: "", display_name: "", email: "", role: "viewer", password: "" };
}

export default {
  template: `
    <div class="page">
      <div class="page-head">
        <div>
          <h1>Benutzer</h1>
          <div class="muted">Lokale Benutzer melden sich mit Passwort an, Entra-Benutzer über Microsoft.</div>
        </div>
        <button class="primary" v-if="!creating" @click="startCreate">Benutzer anlegen</button>
      </div>

      <div v-if="error" class="error">{{ error }}</div>
      <div v-if="notice" class="notice">{{ notice }}</div>

      <form v-if="creating" class="card card-body user-form" @submit.prevent="create">
        <h3>Neuer Benutzer</h3>
        <div class="seg" role="radiogroup" aria-label="Anmeldung">
          <button type="button" v-for="(label, key) in sources" :key="key"
                  :class="{active: form.auth_source === key}" @click="form.auth_source = key">{{ label }}</button>
        </div>
        <p class="muted small" v-if="form.auth_source === 'entra'" style="margin:0">
          Benutzername ist der Anmeldename bei Microsoft (UPN), z. B. <code>max.muster@firma.at</code>.
          Name und E-Mail werden bei der ersten Anmeldung aus Entra übernommen.
          <span v-if="config && !config.entra" class="warn-text">Entra ist am Server noch nicht konfiguriert.</span>
        </p>
        <div class="form-grid">
          <label class="field">
            <span>Benutzername</span>
            <input type="text" v-model="form.username" required autocapitalize="none" spellcheck="false"
                   :placeholder="form.auth_source === 'entra' ? 'max.muster@firma.at' : 'max.muster'">
          </label>
          <label class="field">
            <span>Rolle</span>
            <select v-model="form.role"><option v-for="(label, key) in roles" :key="key" :value="key">{{ label }}</option></select>
          </label>
          <label class="field">
            <span>Anzeigename</span>
            <input type="text" v-model="form.display_name" placeholder="optional">
          </label>
          <label class="field">
            <span>E-Mail</span>
            <input type="email" v-model="form.email" placeholder="optional">
          </label>
          <label class="field" v-if="form.auth_source === 'local'">
            <span>Passwort (mind. 10 Zeichen)</span>
            <span class="input-with-button">
              <input :type="showPassword ? 'text' : 'password'" v-model="form.password" required minlength="10"
                     autocomplete="new-password">
              <button type="button" @click="generate" title="Zufälliges Passwort erzeugen">Erzeugen</button>
            </span>
          </label>
        </div>
        <div class="form-actions">
          <button class="primary" type="submit" :disabled="busy">Anlegen</button>
          <button type="button" class="ghost" @click="creating = false">Abbrechen</button>
        </div>
      </form>

      <form v-if="editing" ref="editForm" class="card card-body user-form" @submit.prevent="save">
        <h3>{{ editedUser.display_name || editedUser.username }}
          <span class="muted small mono" v-if="editedUser.display_name">{{ editedUser.username }}</span></h3>
        <div class="form-grid">
          <label class="field"><span>Anzeigename</span><input type="text" v-model="editing.display_name"></label>
          <label class="field"><span>E-Mail</span><input type="email" v-model="editing.email"></label>
          <label class="field">
            <span>Rolle</span>
            <select v-model="editing.role" :disabled="isMe">
              <option v-for="(label, key) in roles" :key="key" :value="key">{{ label }}</option>
            </select>
          </label>
          <label class="field" v-if="editedUser.auth_source === 'local'">
            <span>Neues Passwort</span>
            <span class="input-with-button">
              <input :type="showPassword ? 'text' : 'password'" v-model="editing.password"
                     placeholder="unverändert" autocomplete="new-password">
              <button type="button" @click="generate" title="Zufälliges Passwort erzeugen">Erzeugen</button>
            </span>
          </label>
        </div>
        <label class="check" v-if="!isMe">
          <input type="checkbox" v-model="editing.is_active"> Aktiv (deaktivierte Benutzer werden sofort abgemeldet)
        </label>
        <div class="muted small">
          {{ sources[editedUser.auth_source] }} · angelegt {{ fmtDate(editedUser.created_at) }}<template v-if="editedUser.password_changed_at"> · Passwort geändert {{ fmtDate(editedUser.password_changed_at) }}</template>
        </div>
        <div class="form-actions">
          <button class="primary" type="submit" :disabled="busy">Speichern</button>
          <button type="button" class="ghost" @click="editing = null">Abbrechen</button>
          <button type="button" @click="endSessions(editedUser)" :disabled="busy || !editedUser.sessions || isMe">Überall abmelden</button>
          <span class="spacer"></span>
          <button type="button" class="danger" @click="remove(editedUser)" :disabled="busy || isMe">Löschen</button>
        </div>
      </form>

      <div class="card">
        <div v-if="loading && !users" class="loading">Lade …</div>
        <div v-else-if="users" class="table-wrap">
          <table>
            <thead><tr>
              <th>Benutzer</th><th>Anmeldung</th><th>Rolle</th><th>Status</th><th>Letzte Anmeldung</th>
              <th class="num">Sitzungen</th><th></th>
            </tr></thead>
            <tbody>
              <tr v-for="u in users" :key="u.id" :class="{selected: editing && editing.id === u.id}">
                  <td>
                    <div>{{ u.display_name || u.username }}
                      <span v-if="u.id === session.user.id" class="badge">du</span></div>
                    <div class="muted small mono" v-if="u.display_name">{{ u.username }}</div>
                  </td>
                  <td>{{ sources[u.auth_source] || u.auth_source }}</td>
                  <td><span class="badge" :class="{accent: u.role === 'admin'}">{{ roles[u.role] || u.role }}</span></td>
                  <td><span class="badge" :class="u.is_active ? 'ok' : 'danger'">{{ u.is_active ? 'aktiv' : 'deaktiviert' }}</span></td>
                  <td :title="fmtDate(u.last_login)">{{ u.last_login ? ago(u.last_login) : 'nie' }}</td>
                  <td class="num">{{ u.sessions }}</td>
                  <td class="nowrap" style="text-align:right">
                    <button class="ghost" @click="startEdit(u)">{{ editing && editing.id === u.id ? 'Schließen' : 'Bearbeiten' }}</button>
                  </td>
                </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>`,
  data() {
    return {
      users: null, loading: false, error: null, notice: null, busy: false, config: null,
      creating: false, form: emptyForm(), editing: null, showPassword: false,
      roles: ROLES, sources: SOURCES, session,
    };
  },
  computed: {
    editedUser() { return this.users?.find((u) => u.id === this.editing?.id) || {}; },
    isMe() { return this.editing?.id === session.user.id; },
  },
  created() {
    this.load();
    api("/auth/config").then((c) => { this.config = c; }).catch(() => {});
  },
  methods: {
    ago,
    fmtDate,
    async load() {
      this.loading = true;
      try {
        this.users = await api("/users");
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },
    async run(fn, notice) {
      this.busy = true;
      this.error = null;
      this.notice = null;
      try {
        await fn();
        this.notice = notice;
        await this.load();
        return true;
      } catch (e) {
        this.error = e.message;
        return false;
      } finally {
        this.busy = false;
      }
    },
    startCreate() {
      this.form = emptyForm();
      this.creating = true;
      this.editing = null;
      this.showPassword = false;
    },
    generate() {
      const pw = randomPassword();
      if (this.editing) this.editing.password = pw; else this.form.password = pw;
      this.showPassword = true;
    },
    async create() {
      const body = { ...this.form };
      if (body.auth_source === "entra") delete body.password;
      const shownPassword = this.showPassword && body.password;
      const ok = await this.run(() => send("POST", "/users", body),
        shownPassword ? `Benutzer ${body.username.toLowerCase()} angelegt. Passwort: ${body.password}`
          : `Benutzer ${body.username.toLowerCase()} angelegt.`);
      if (ok) this.creating = false;
    },
    startEdit(u) {
      this.creating = false;
      this.showPassword = false;
      this.editing = this.editing?.id === u.id ? null
        : { id: u.id, display_name: u.display_name || "", email: u.email || "", role: u.role, is_active: u.is_active, password: "" };
      if (this.editing) this.$nextTick(() => this.$refs.editForm?.scrollIntoView({ block: "nearest", behavior: "smooth" }));
    },
    async save() {
      const { id, password, ...body } = this.editing;
      if (password) body.password = password;
      if (id === session.user.id) { delete body.role; delete body.is_active; }
      const shown = password && this.showPassword ? ` Neues Passwort: ${password}` : "";
      const ok = await this.run(() => send("PATCH", `/users/${id}`, body), `Gespeichert.${shown}`);
      if (ok) {
        this.editing = null;
        if (id === session.user.id) session.user = { ...session.user, ...body };
      }
    },
    async endSessions(u) {
      await this.run(() => send("DELETE", `/users/${u.id}/sessions`), `${u.username} wurde überall abgemeldet.`);
    },
    async remove(u) {
      if (!confirm(`Benutzer ${u.username} wirklich löschen?`)) return;
      const ok = await this.run(() => send("DELETE", `/users/${u.id}`), `${u.username} gelöscht.`);
      if (ok) this.editing = null;
    },
  },
};

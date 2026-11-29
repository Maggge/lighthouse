// Own account: profile and password change (local users).

import { logout, send, session } from "../api.js";
import { fmtDate } from "../util.js";

const ROLES = { admin: "Admin", viewer: "Leser" };
const METHODS = { local: "Passwort", entra: "Microsoft Entra", token: "API-Token" };

export default {
  template: `
    <div class="page narrow">
      <div class="page-head"><div><h1>Mein Konto</h1></div></div>

      <div class="card card-body" style="margin-bottom:16px">
        <dl class="kv">
          <dt>Benutzername</dt><dd class="mono">{{ user.username }}</dd>
          <dt>Name</dt><dd>{{ user.display_name || '–' }}</dd>
          <dt>E-Mail</dt><dd>{{ user.email || '–' }}</dd>
          <dt>Rolle</dt><dd>{{ roles[user.role] || user.role }}</dd>
          <dt>Angemeldet über</dt><dd>{{ methods[user.auth_method] || user.auth_method }}</dd>
          <dt>Letzte Anmeldung</dt><dd>{{ fmtDate(user.last_login) }}</dd>
        </dl>
      </div>

      <form v-if="canChangePassword" class="card card-body user-form" @submit.prevent="submit">
        <h3>Passwort ändern</h3>
        <label class="field">
          <span>Aktuelles Passwort</span>
          <input type="password" v-model="current" autocomplete="current-password" required>
        </label>
        <label class="field">
          <span>Neues Passwort (mind. 10 Zeichen)</span>
          <input type="password" v-model="next" autocomplete="new-password" minlength="10" required>
        </label>
        <label class="field">
          <span>Neues Passwort wiederholen</span>
          <input type="password" v-model="repeat" autocomplete="new-password" required>
        </label>
        <div v-if="error" class="error" style="margin:0">{{ error }}</div>
        <div v-if="done" class="notice" style="margin:0">Passwort geändert. Andere Sitzungen wurden abgemeldet.</div>
        <div class="form-actions">
          <button class="primary" type="submit" :disabled="busy">Passwort ändern</button>
        </div>
      </form>
      <div v-else-if="user.auth_source === 'entra'" class="card card-body muted">
        Dein Passwort wird bei Microsoft verwaltet.
      </div>
      <button class="account-logout" @click="logout">Abmelden</button>
    </div>`,
  data() {
    return { current: "", next: "", repeat: "", error: null, done: false, busy: false, roles: ROLES, methods: METHODS };
  },
  computed: {
    user() { return session.user; },
    canChangePassword() { return this.user.auth_source === "local" && this.user.auth_method === "local"; },
  },
  methods: {
    fmtDate,
    logout,
    async submit() {
      this.error = null;
      this.done = false;
      if (this.next !== this.repeat) {
        this.error = "Die neuen Passwörter stimmen nicht überein.";
        return;
      }
      this.busy = true;
      try {
        await send("POST", "/auth/password", { current_password: this.current, new_password: this.next });
        this.current = this.next = this.repeat = "";
        this.done = true;
      } catch (e) {
        this.error = e.message;
      } finally {
        this.busy = false;
      }
    },
  },
};

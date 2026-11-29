import { api, apiUrl, send } from "../api.js";
import { route } from "../router.js";

// Error from the Entra callback (?login_error=...), read once and removed from the URL.
function takeLoginError() {
  const params = new URLSearchParams(location.search);
  const error = params.get("login_error");
  if (error) history.replaceState(null, "", location.pathname + location.hash);
  return error;
}

const MS_LOGO = `<svg viewBox="0 0 21 21" width="16" height="16" aria-hidden="true">
  <rect x="1" y="1" width="9" height="9" fill="#f25022"/><rect x="11" y="1" width="9" height="9" fill="#7fba00"/>
  <rect x="1" y="11" width="9" height="9" fill="#00a4ef"/><rect x="11" y="11" width="9" height="9" fill="#ffb900"/></svg>`;

export default {
  emits: ["login"],
  template: `
    <div class="login">
      <div class="card">
        <div class="card-body">
          <div class="logo"><img src="img/lighthouse.svg" alt="">Lighthouse</div>
          <div v-if="error" class="error" style="margin:0" role="alert">{{ error }}</div>

          <div v-if="!config" class="loading" style="padding:8px 0">Lade …</div>
          <template v-else>
            <div v-if="config.setup_required" class="setup">
              <strong>Noch keine Benutzer angelegt.</strong>
              Den ersten Admin auf dem Server anlegen:
              <pre>uv run lighthouse-admin create-user &lt;name&gt;</pre>
            </div>

            <a v-if="config.entra" class="btn sso" :href="entraUrl">
              <span v-html="msLogo"></span> Mit Microsoft anmelden
            </a>
            <div v-if="config.entra && config.local_login" class="divider"><span>oder</span></div>

            <form v-if="config.local_login" @submit.prevent="submit" class="login-form">
              <label class="field">
                <span>Benutzername</span>
                <input type="text" v-model="username" autocomplete="username" autocapitalize="none"
                       spellcheck="false" required :autofocus="!config.entra">
              </label>
              <label class="field">
                <span>Passwort</span>
                <input type="password" v-model="password" autocomplete="current-password" required>
              </label>
              <button class="primary" type="submit" :disabled="busy || !username || !password">
                {{ busy ? 'Anmelden …' : 'Anmelden' }}
              </button>
            </form>
            <p v-if="!config.local_login && !config.entra" class="muted" style="margin:0">
              Keine Anmeldemethode aktiviert (<code>LIGHTHOUSE_LOCAL_LOGIN</code> / Entra-Einstellungen).
            </p>
          </template>
        </div>
      </div>
    </div>`,
  data() {
    return { config: null, username: "", password: "", error: takeLoginError(), busy: false, msLogo: MS_LOGO };
  },
  computed: {
    // come back to the page that was open before the login
    entraUrl() { return apiUrl("/auth/entra/login", { next: route.path === "/login" ? "/" : location.hash.slice(1) }); },
  },
  async created() {
    try {
      this.config = await api("/auth/config");
    } catch (e) {
      this.error = `Server nicht erreichbar: ${e.message}`;
    }
  },
  methods: {
    async submit() {
      this.busy = true;
      this.error = null;
      try {
        const user = await send("POST", "/auth/login", { username: this.username, password: this.password },
          { quiet401: true });
        this.password = "";
        this.$emit("login", user);
      } catch (e) {
        this.error = e.status === 401 || e.status === 429 || e.status === 403 ? e.message : `Fehler: ${e.message}`;
      } finally {
        this.busy = false;
      }
    },
  },
};

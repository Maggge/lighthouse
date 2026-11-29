import { api, auth } from "../api.js";

export default {
  emits: ["login"],
  template: `
    <div class="login">
      <form class="card" @submit.prevent="submit">
        <div class="card-body">
          <div class="logo"><img src="img/lighthouse.svg" alt="">Lighthouse</div>
          <p class="muted" style="margin:0">Mit dem Admin-Token anmelden (<code>LIGHTHOUSE_ADMIN_TOKEN</code> aus der <code>.env</code> des Servers).</p>
          <label class="field">
            <span>Admin-Token</span>
            <input type="password" v-model="token" autocomplete="current-password" autofocus required>
          </label>
          <div v-if="error" class="error" style="margin:0">{{ error }}</div>
          <button class="primary" type="submit" :disabled="busy || !token">{{ busy ? 'Prüfe …' : 'Anmelden' }}</button>
        </div>
      </form>
    </div>`,
  data() {
    return { token: "", error: null, busy: false };
  },
  methods: {
    async submit() {
      this.busy = true;
      this.error = null;
      try {
        await api("/summary", {}, { token: this.token.trim() });
        auth.set(this.token.trim());
        this.$emit("login");
      } catch (e) {
        this.error = e.status === 401 ? "Token ungültig." : `Server nicht erreichbar: ${e.message}`;
      } finally {
        this.busy = false;
      }
    },
  },
};

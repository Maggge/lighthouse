import { createApp } from "vue";
import { api, isAdmin, logout, onUnauthorized, session } from "./api.js";
import { go, route } from "./router.js";
import { ago, fmtNumber, plural } from "./util.js";
import AccountView from "./views/account.js";
import HostView from "./views/host.js";
import HostsView from "./views/hosts.js";
import LoginView from "./views/login.js";
import MapView from "./views/map.js";
import PackagesView from "./views/packages.js";
import SearchView from "./views/search.js";
import ServicesView from "./views/services.js";
import UpdateRunView from "./views/update-run.js";
import UpdatesView from "./views/updates.js";
import UsersView from "./views/users.js";
import VulnView from "./views/vuln.js";
import VulnsView from "./views/vulns.js";

const VIEWS = {
  map: MapView,
  search: SearchView,
  packages: PackagesView,
  services: ServicesView,
  hosts: HostsView,
  host: HostView,
  vulns: VulnsView,
  vuln: VulnView,
  updates: UpdatesView,
  update: UpdateRunView,
  users: UsersView,
  account: AccountView,
};

// "openssl <3.0.15" or "nginx >=1.24,<1.26" -> package search with version range
const PACKAGE_RANGE = /^\s*([^\s<>=!]+)\s*((?:[<>]=?|==?|!=)\s*\S.*)$/;

const App = {
  components: { LoginView },
  template: `
    <div v-if="checking" class="boot">Lighthouse …</div>
    <LoginView v-else-if="!session.user" @login="onLogin" />
    <template v-else>
      <header class="topbar">
        <a class="brand" href="#/map"><img src="img/lighthouse.svg" alt="">Lighthouse</a>
        <nav class="nav">
          <a href="#/map" :class="{active: route.name === 'map'}">Nodemap</a>
          <a href="#/hosts" :class="{active: route.name === 'hosts' || route.name === 'host'}">Hosts</a>
          <a href="#/packages" :class="{active: route.name === 'packages'}">Pakete</a>
          <a href="#/vulns" :class="{active: route.name === 'vulns' || route.name === 'vuln'}">Schwachstellen</a>
          <a href="#/updates" :class="{active: route.name === 'updates' || route.name === 'update'}">Updates<span
             v-if="pendingApprovals" class="nav-count" :title="pendingApprovals + ' Update(s) warten auf Freigabe'">{{ pendingApprovals }}</span></a>
          <a v-if="admin" href="#/users" :class="{active: route.name === 'users'}">Benutzer</a>
        </nav>
        <form class="topsearch" @submit.prevent="submitSearch" role="search">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2"><circle cx="8.5" cy="8.5" r="6"/><path d="m13 13 5 5"/></svg>
          <input ref="search" type="search" v-model="q" aria-label="Suche"
                 placeholder="Suchen: Host, Paket, IP, Port … oder openssl <3.0.15">
          <kbd v-if="!q">/</kbd>
        </form>
        <span class="spacer"></span>
        <span class="stats" v-if="summary" :title="'Letzter Scan: ' + (summary.last_scan || '–')">
          {{ plural(summary.hosts, 'Host', 'Hosts') }} · {{ fmt(summary.containers) }} Container · Scan {{ ago(summary.last_scan) }}
        </span>
        <a class="user-link" href="#/account" :class="{active: route.name === 'account'}"
           :title="session.user.username + ' (' + session.user.role + ')'">
          <span class="avatar">{{ initials }}</span><span class="user-name">{{ session.user.display_name || session.user.username }}</span>
        </a>
        <button class="ghost logout" @click="logout" title="Abmelden">Abmelden</button>
      </header>
      <main>
        <component v-if="view" :is="view" :key="viewKey" />
        <div v-else class="page"><div class="empty">Seite nicht gefunden. <a href="#/map">Zur Nodemap</a></div></div>
      </main>
    </template>`,
  data() {
    return { checking: true, session, route, q: "", summary: null, pendingApprovals: 0 };
  },
  computed: {
    view() {
      if (route.name === "users" && !this.admin) return null;
      return VIEWS[route.name] || null;
    },
    admin() { return isAdmin(); },
    initials() {
      const u = session.user;
      const name = (u.display_name || u.username).replace(/@.*/, "");
      const parts = name.split(/[\s._-]+/).filter(Boolean);
      return ((parts[0]?.[0] || "") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase() || "?";
    },
    // the host page is re-created per host; other views react to query changes themselves
    viewKey() {
      if (route.name === "host") return `host-${route.params.id}`;
      if (route.name === "vuln") return `vuln-${route.params.id}`;
      if (route.name === "update") return `update-${route.params.id}`;
      return route.name;
    },
  },
  watch: {
    "route.query.q": { immediate: true, handler(v) { if (route.name === "search") this.q = v || ""; } },
    "route.name"(name) {
      if (name !== "search") this.q = "";
      if (session.user) this.loadApprovals();
    },
    "session.user"(user) { if (!user) this.summary = null; },
  },
  mounted() { this.observeTopbar(); },
  updated() { this.observeTopbar(); },
  created() {
    onUnauthorized(() => { session.user = null; });
    // runs planned/approved somewhere: update the "Freigabe nötig" counter in the navigation
    window.addEventListener("lighthouse:runs-changed", () => { if (session.user) this.loadApprovals(); });
    setInterval(() => { if (session.user && !document.hidden) this.loadApprovals(); }, 60_000);
    this.checkSession();
    window.addEventListener("keydown", (e) => {
      const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
      if (e.key === "/" && !typing && this.$refs.search) {
        e.preventDefault();
        this.$refs.search.focus();
        this.$refs.search.select();
      }
    });
  },
  methods: {
    fmt: fmtNumber,
    plural,
    ago,
    async loadSummary() {
      try { this.summary = await api("/summary"); } catch { this.summary = null; }
      this.loadApprovals();
    },
    async loadApprovals() {
      try { this.pendingApprovals = (await api("/remediations/summary")).pending_approval; } catch { this.pendingApprovals = 0; }
    },
    async checkSession() {
      try {
        session.user = await api("/auth/me");
        this.loadSummary();
      } catch {
        session.user = null;
      } finally {
        this.checking = false;
      }
    },
    onLogin(user) {
      session.user = user;
      this.loadSummary();
    },
    logout,
    // full-height pages (node map) need the real height of the top bar, which wraps on phones
    observeTopbar() {
      const bar = document.querySelector(".topbar");
      if (!bar || bar === this.observedBar) return;
      this.observedBar = bar;
      this.topbarObserver?.disconnect();
      this.topbarObserver = new ResizeObserver(() => {
        document.documentElement.style.setProperty("--topbar-actual", `${bar.offsetHeight}px`);
      });
      this.topbarObserver.observe(bar);
    },
    submitSearch() {
      const q = this.q.trim();
      if (!q) return;
      if (/^CVE-\d{4}-\d{4,}$/i.test(q)) {
        go(`/vulns/${q.toUpperCase()}`);
        this.$refs.search.blur();
        return;
      }
      const m = q.match(PACKAGE_RANGE);
      if (m) go("/packages", { mode: "name", term: m[1], version: m[2].replace(/\s+/g, "") });
      else go("/search", { q });
      this.$refs.search.blur();
    },
  },
};

createApp(App).mount("#app");

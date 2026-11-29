// API client. The admin token is kept in localStorage and sent as Bearer token.

const TOKEN_KEY = "lighthouse.token";
// relative to /ui/, so the interface also works behind a reverse proxy with a path prefix
const API_BASE = new URL("../api/v1", document.baseURI).pathname;

export const auth = {
  get token() {
    try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
  },
  set(token) {
    try { localStorage.setItem(TOKEN_KEY, token); } catch { /* private mode */ }
  },
  clear() {
    try { localStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ }
  },
};

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

let unauthorizedHandler = () => {};
export function onUnauthorized(fn) { unauthorizedHandler = fn; }

function buildUrl(path, params) {
  const url = new URL(API_BASE + path, location.origin);
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, v);
  }
  return url;
}

/**
 * GET an API path. With {withTotal: true} returns {data, total}; total comes from the
 * X-Total-Count header (paged host lists) or is null if the endpoint does not send it.
 */
export async function api(path, params = {}, { withTotal = false, token = auth.token, signal } = {}) {
  const res = await fetch(buildUrl(path, params), {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal,
  });
  if (res.status === 401) {
    unauthorizedHandler();
    throw new ApiError(401, "Nicht angemeldet");
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body.detail) message = typeof body.detail === "string" ? body.detail : body.detail.map((d) => d.msg).join(", ");
    } catch { /* not JSON */ }
    throw new ApiError(res.status, message);
  }
  const data = await res.json();
  if (!withTotal) return data;
  const total = res.headers.get("X-Total-Count");
  return { data, total: total === null ? null : Number(total) };
}

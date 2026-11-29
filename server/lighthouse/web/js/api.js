// API client. Authentication is the HttpOnly session cookie set by /auth/login or the
// Entra callback; JavaScript never sees the session token.

import { reactive } from "vue";

// relative to /ui/, so the interface also works behind a reverse proxy with a path prefix
const API_BASE = new URL("../api/v1", document.baseURI).pathname;

// Logged-in user (from /auth/me), shared by all views.
export const session = reactive({ user: null });

export function isAdmin() {
  return session.user?.role === "admin";
}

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

export function apiUrl(path, params) {
  return buildUrl(path, params).toString();
}

async function request(method, path, { params, body, signal, quiet401 = false } = {}) {
  const headers = { Accept: "application/json", "X-Requested-With": "lighthouse" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(buildUrl(path, params), {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    signal,
  });
  if (res.ok) return res;
  if (res.status === 401 && !quiet401) {
    unauthorizedHandler();
    throw new ApiError(401, "Nicht angemeldet");
  }
  let message = `${res.status} ${res.statusText}`;
  try {
    const data = await res.json();
    if (data.detail) message = typeof data.detail === "string" ? data.detail : data.detail.map((d) => d.msg).join(", ");
  } catch { /* not JSON */ }
  throw new ApiError(res.status, message);
}

/**
 * GET an API path. With {withTotal: true} returns {data, total}; total comes from the
 * X-Total-Count header (paged host lists) or is null if the endpoint does not send it.
 */
export async function api(path, params = {}, { withTotal = false, signal } = {}) {
  const res = await request("GET", path, { params, signal });
  const data = await res.json();
  if (!withTotal) return data;
  const total = res.headers.get("X-Total-Count");
  return { data, total: total === null ? null : Number(total) };
}

/** POST/PATCH/DELETE with a JSON body. Returns the parsed response or null (204). */
export async function send(method, path, body, { quiet401 = false } = {}) {
  const res = await request(method, path, { body, quiet401 });
  return res.status === 204 ? null : res.json();
}

export async function logout() {
  try { await send("POST", "/auth/logout", undefined, { quiet401: true }); } catch { /* session is gone anyway */ }
  session.user = null;
}

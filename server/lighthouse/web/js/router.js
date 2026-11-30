// Minimal hash router: #/path?query

import { reactive } from "vue";

export const route = reactive({ path: "/map", query: {}, params: {}, name: "map" });

const ROUTES = [
  { name: "map", re: /^\/map$/ },
  { name: "search", re: /^\/search$/ },
  { name: "packages", re: /^\/packages$/ },
  { name: "services", re: /^\/services$/ },
  { name: "hosts", re: /^\/hosts$/ },
  { name: "host", re: /^\/hosts\/(?<id>\d+)$/ },
  { name: "vulns", re: /^\/vulns$/ },
  { name: "vuln", re: /^\/vulns\/(?<id>CVE-\d{4}-\d+)$/i },
  { name: "updates", re: /^\/updates$/ },
  { name: "update", re: /^\/updates\/(?<id>\d+)$/ },
  { name: "users", re: /^\/users$/ },
  { name: "account", re: /^\/account$/ },
];

function parse() {
  const hash = location.hash.replace(/^#/, "") || "/map";
  let [path, qs] = hash.split("?");
  if (path === "/" || path === "") path = "/map";
  const match = ROUTES.map((r) => ({ r, m: path.match(r.re) })).find((x) => x.m);
  route.path = path;
  route.name = match ? match.r.name : "notfound";
  route.params = match?.m.groups ? { ...match.m.groups } : {};
  route.query = Object.fromEntries(new URLSearchParams(qs || ""));
}

window.addEventListener("hashchange", parse);
parse();

export function href(path, query = {}) {
  const qs = new URLSearchParams(
    Object.entries(query).filter(([, v]) => v !== undefined && v !== null && v !== "" && v !== false),
  ).toString();
  return "#" + path + (qs ? "?" + qs : "");
}

export function go(path, query = {}) {
  location.hash = href(path, query);
}

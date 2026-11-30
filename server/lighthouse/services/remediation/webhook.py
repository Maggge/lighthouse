"""Webhook templates: {{ placeholders }} in URL, headers and body, and sending the request.

JSON/form bodies are written as JSON. A string that consists of exactly one placeholder is
replaced by the native value (e.g. ``"{{ packages }}"`` -> a JSON list); placeholders inside
longer strings are inserted as text (lists joined by spaces). Filters make text of a value:
``{{ packages | join }}`` (spaces), ``| csv``, ``| lines``, ``| json``, ``{{ test | text }}``. Values are never pasted into the
JSON source, so they cannot break or extend the structure."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
from sqlmodel import Session, select

from ...config import get_settings
from ...models import (
    AppSetting, Host, HostKind, IpAddress, Remediation, RemediationItem, Severity, UpdatePolicy, UpdateWebhook,
)
from .. import crypto
from ..cve.binaries import binaries_for

# {{ path }} or {{ path | filter }}; filters turn values into text: text/join (spaces), csv, lines, json
_EXPR = r"\{\{\s*([A-Za-z_][\w.]*)\s*(?:\|\s*([a-z]+)\s*)?\}\}"
PLACEHOLDER = re.compile(_EXPR)
WHOLE = re.compile(r"^\s*" + _EXPR + r"\s*$")
FILTERS = ("text", "join", "csv", "lines", "json")
VAR_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
METHODS = ("POST", "PUT", "PATCH", "GET")
BODY_TYPES = ("json", "form", "none")
EXCERPT = 2000

transport: httpx.BaseTransport | None = None  # tests: httpx.MockTransport
RETRY_DELAYS = (5, 20)  # seconds between attempts on connection errors / 5xx


class TemplateError(ValueError):
    pass


# --------------------------------------------------------------------------- templates


def lookup(context: dict, path: str) -> Any:
    value: Any = context
    for part in path.split("."):
        if value is None:
            return None  # e.g. {{ container.name }} for a host: empty
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            raise TemplateError(f"Unbekannter Platzhalter {{{{ {path} }}}}")
    return value


def as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return " ".join(as_text(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def evaluate(context: dict, path: str, flt: str | None) -> Any:
    value = lookup(context, path)
    if flt is None:
        return value
    if flt not in FILTERS:
        raise TemplateError(f"Unbekannter Filter „{flt}“ (möglich: {', '.join(FILTERS)})")
    items = value if isinstance(value, (list, tuple)) else [value]
    if flt == "json":
        return json.dumps(value, ensure_ascii=False)
    if flt == "csv":
        return ",".join(as_text(v) for v in items)
    if flt == "lines":
        return "\n".join(as_text(v) for v in items)
    return " ".join(as_text(v) for v in items)


def render_text(template: str, context: dict, escape=None) -> str:
    def sub(m: re.Match) -> str:
        text = as_text(evaluate(context, m[1], m[2]))
        return escape(text) if escape else text
    return PLACEHOLDER.sub(sub, template or "")


def render_value(value: Any, context: dict) -> Any:
    if isinstance(value, str):
        m = WHOLE.match(value)
        return evaluate(context, m[1], m[2]) if m else render_text(value, context)
    if isinstance(value, list):
        return [render_value(v, context) for v in value]
    if isinstance(value, dict):
        return {render_text(k, context): render_value(v, context) for k, v in value.items()}
    return value


def parse_body(body: str) -> Any:
    if not (body or "").strip():
        return {}
    try:
        return json.loads(body)
    except ValueError as exc:
        raise TemplateError(f"Body ist kein gültiges JSON: {exc}") from exc


def form_pairs(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """{"variables": {"A": "1"}} -> variables[A]=1 (GitLab/Rails style); lists of plain values
    become text joined by spaces (form fields are text)."""
    pairs: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            pairs += form_pairs(v, f"{prefix}[{k}]" if prefix else str(k))
    elif isinstance(value, list) and any(isinstance(v, (dict, list)) for v in value):
        for v in value:
            pairs += form_pairs(v, f"{prefix}[]")
    else:
        pairs.append((prefix, as_text(value)))
    return pairs


@dataclass
class RenderedRequest:
    method: str
    url: str
    headers: dict[str, str]
    content: bytes | None
    content_type: str | None
    secrets: list[str] = field(default_factory=list)  # values to mask in logs

    def masked(self) -> str:
        """Text form for the UI/log with all secret values replaced."""
        lines = [f"{self.method} {self.url}"]
        lines += [f"{k}: {v}" for k, v in self.headers.items()]
        if self.content is not None:
            lines += ["", self.content.decode("utf-8", "replace")]
        return mask("\n".join(lines), self.secrets)[:EXCERPT * 2]


def mask(text: str, secrets: list[str]) -> str:
    for s in sorted({s for s in secrets if s and len(s) >= 3}, key=len, reverse=True):
        text = text.replace(s, crypto.MASK)
        text = text.replace(quote(s, safe=""), crypto.MASK)
    return text


def header_list(webhook: UpdateWebhook) -> list[dict]:
    return json.loads(webhook.headers or "[]")


def variable_defs(webhook: UpdateWebhook) -> list[dict]:
    return json.loads(webhook.variables or "[]")


def render(webhook: UpdateWebhook, context: dict, header_values: dict[str, str] | None = None,
           secrets: list[str] | None = None) -> RenderedRequest:
    """Build the request. ``header_values`` are the decrypted header values (default: decrypt here)."""
    secrets = list(secrets or [])
    url_template = (webhook.url or "").strip()
    if m := WHOLE.match(url_template):
        url = as_text(evaluate(context, m[1], m[2]))
    else:
        url = render_text(url_template, context, escape=lambda t: quote(t, safe=""))
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise TemplateError(f"URL „{url[:200]}“ ist keine http(s)-Adresse")

    headers: dict[str, str] = {"User-Agent": "Lighthouse-Webhook/1"}
    for h in header_list(webhook):
        raw = (header_values or {}).get(h["name"]) if header_values is not None else crypto.decrypt(h.get("value"))
        value = render_text(raw or "", context)
        if h.get("secret"):
            secrets.append(value)
        headers[h["name"]] = value

    content = content_type = None
    if webhook.body_type != "none" and webhook.method != "GET":
        data = render_value(parse_body(webhook.body), context)
        if webhook.body_type == "form":
            if not isinstance(data, dict):
                raise TemplateError("Ein Form-Body muss ein JSON-Objekt sein")
            content, content_type = urlencode(form_pairs(data)).encode(), "application/x-www-form-urlencoded"
        else:
            content, content_type = json.dumps(data, ensure_ascii=False).encode(), "application/json"
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = content_type
    return RenderedRequest(webhook.method, url, headers, content, content_type, secrets)


# --------------------------------------------------------------------------- context


def base_url(session: Session) -> str:
    """Public URL of Lighthouse for links and the callback (LIGHTHOUSE_PUBLIC_URL, else the URL
    an admin last used the web interface with)."""
    configured = get_settings().public_url.rstrip("/")
    if configured:
        return configured
    row = session.get(AppSetting, "server.base_url")
    return json.loads(row.value).rstrip("/") if row and row.value not in (None, "null") else ""


def policy_variables(policy: UpdatePolicy | None, webhook: UpdateWebhook) -> tuple[dict[str, str], list[str]]:
    """Variable values for this target (defaults from the webhook), plus the secret ones."""
    stored = json.loads(policy.variables or "{}") if policy else {}
    values, secrets = {}, []
    for d in variable_defs(webhook):
        raw = stored.get(d["name"])
        value = crypto.decrypt(raw) if raw not in (None, "") else (d.get("default") or "")
        values[d["name"]] = value
        if d.get("secret") and value:
            secrets.append(value)
    return values, secrets


def target_name(host: Host, parent: Host | None) -> str:
    if host.kind == HostKind.CONTAINER:
        return f"{parent.hostname if parent else '?'}/{host.container_name}"
    return host.hostname or f"host-{host.id}"


def _ips(session: Session, host_id: int) -> list[str]:
    rows = session.exec(select(IpAddress.address, IpAddress.scope).where(IpAddress.host_id == host_id)).all()
    return sorted(a for a, scope in rows if scope not in ("host", "link") and not a.startswith("127."))


def build_context(session: Session, rem: Remediation, items: list[RemediationItem], webhook: UpdateWebhook,
                  policy: UpdatePolicy | None, callback_token: str | None, test: bool = False,
                  mask_secrets: bool = False) -> tuple[dict, list[str]]:
    """Template variables of a run, plus the secret values (for masking)."""
    target = session.get(Host, rem.host_id)
    parent = session.get(Host, target.parent_id) if target.parent_id else None
    machine = parent or target
    variables, secrets = policy_variables(policy, webhook)
    if mask_secrets:
        secret_names = {d["name"] for d in variable_defs(webhook) if d.get("secret")}
        variables = {k: (crypto.MASK if k in secret_names and v else v) for k, v in variables.items()}
    binaries = binaries_for(session, [(target.id, i.package, i.manager) for i in items])
    packages = sorted({b.name for i in items for b in binaries.get((target.id, i.package), [])}
                      or {i.package for i in items})
    url = base_url(session)
    severities = [i.severity for i in items]
    worst = min(severities, key=lambda s: Severity.RANK.get(s, 99)) if severities else None
    context = {
        "host": {
            "id": machine.id, "hostname": machine.hostname, "fqdn": machine.fqdn or machine.hostname,
            "machine_id": machine.machine_id, "ips": _ips(session, machine.id), "os_id": machine.os_id,
            "os_version": machine.os_version_id, "os": machine.os_pretty_name,
        },
        "container": {
            "id": target.id, "name": target.container_name, "runtime": target.container_runtime,
            "image": target.image, "container_id": target.container_id, "os_id": target.os_id,
            "os_version": target.os_version_id, "os": target.os_pretty_name,
        } if target.kind == HostKind.CONTAINER else None,
        "target": {"id": target.id, "kind": target.kind, "name": target_name(target, parent)},
        "packages": packages,
        "source_packages": sorted({i.package for i in items}),
        "cves": sorted({i.cve_id for i in items}),
        "items": [{"cve": i.cve_id, "package": i.package, "installed_version": i.installed_version,
                   "fixed_version": i.fixed_version, "severity": i.severity, "kev": i.kev} for i in items],
        "max_severity": worst,
        "kev": any(i.kev for i in items),
        "remediation": {"id": rem.id, "url": f"{url}/#/updates/{rem.id}" if url else "", "reason": rem.reason,
                        "planned_for": rem.planned_for.isoformat() if rem.planned_for else None},
        "callback": {"url": f"{url}/api/v1/remediations/{rem.id}/callback" if url else "",
                     "token": (crypto.MASK if mask_secrets else callback_token) if callback_token else ""},
        "lighthouse_url": url,
        "vars": variables,
        "test": test,
    }
    if callback_token and not mask_secrets:
        secrets.append(callback_token)
    return context, secrets


def sample_context(webhook_vars: list[dict]) -> dict:
    """Context with every placeholder present (validation when saving a webhook)."""
    return {
        "host": {"id": 1, "hostname": "web01", "fqdn": "web01.example.org", "machine_id": "0" * 32,
                 "ips": ["10.0.0.1"], "os_id": "debian", "os_version": "12", "os": "Debian GNU/Linux 12"},
        "container": {"id": 2, "name": "app", "runtime": "docker", "image": "registry/app:1", "container_id": "abc",
                      "os_id": "alpine", "os_version": "3.20", "os": "Alpine"},
        "target": {"id": 1, "kind": "host", "name": "web01"},
        "packages": ["libssl3", "openssl"], "source_packages": ["openssl"], "cves": ["CVE-2024-6119"],
        "items": [{"cve": "CVE-2024-6119", "package": "openssl", "installed_version": "1", "fixed_version": "2",
                   "severity": "high", "kev": False}],
        "max_severity": "high", "kev": False,
        "remediation": {"id": 1, "url": "https://lighthouse/#/updates/1", "reason": "auto", "planned_for": None},
        "callback": {"url": "https://lighthouse/api/v1/remediations/1/callback", "token": "lhr_x"},
        "lighthouse_url": "https://lighthouse",
        "vars": {d["name"]: d.get("default") or "x" for d in webhook_vars},
        "test": False,
    }


# --------------------------------------------------------------------------- sending


@dataclass
class SendResult:
    ok: bool
    status: int | None
    body: str
    error: str | None = None
    maybe_sent: bool = False  # timeout after sending: the pipeline may have started


def send(req: RenderedRequest, timeout: float, verify_tls: bool) -> SendResult:
    """Send with retries on connection errors and 5xx only (never after a read timeout: that
    request may have started a pipeline already)."""
    last: SendResult | None = None
    for attempt in range(len(RETRY_DELAYS) + 1):
        if attempt:
            time.sleep(RETRY_DELAYS[attempt - 1])
        try:
            with httpx.Client(transport=transport, timeout=timeout, verify=verify_tls,
                              follow_redirects=False) as client:
                r = client.request(req.method, req.url, headers=req.headers, content=req.content)
        except httpx.TimeoutException as exc:
            if isinstance(exc, httpx.ConnectTimeout):
                last = SendResult(False, None, "", f"Verbindung: Zeitüberschreitung ({exc})")
                continue
            return SendResult(False, None, "", f"Keine Antwort innerhalb von {timeout:.0f} s", maybe_sent=True)
        except httpx.HTTPError as exc:
            last = SendResult(False, None, "", f"Verbindungsfehler: {exc}")
            continue
        body = mask(r.text[:EXCERPT], req.secrets)
        if r.status_code >= 500:
            last = SendResult(False, r.status_code, body, f"HTTP {r.status_code}")
            continue
        if 200 <= r.status_code < 300:
            return SendResult(True, r.status_code, body)
        return SendResult(False, r.status_code, body, f"HTTP {r.status_code}")
    return last

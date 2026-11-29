"""Microsoft Entra ID login: OpenID Connect authorization code flow with PKCE.

The ID token comes straight from the token endpoint (authenticated with the client secret);
its signature is still verified against the tenant's published keys.
"""

import base64
import hashlib
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
import jwt

from ..config import Settings

log = logging.getLogger(__name__)

AUTHORITY = "https://login.microsoftonline.com/{tenant}/v2.0"
SCOPES = "openid profile email"
_METADATA_TTL_S = 3600
_JWKS_MIN_REFRESH_S = 300  # unknown key id: refetch the keys, but not more often than this

# Tests replace this with an httpx.MockTransport.
transport: httpx.BaseTransport | None = None


class EntraError(Exception):
    """Login failed for technical reasons (details in the log, short message for the UI)."""


@dataclass
class LoginRequest:
    url: str
    state: str
    nonce: str
    verifier: str


def _pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


class EntraClient:
    def __init__(self, settings: Settings):
        self.tenant = settings.entra_tenant_id
        self.client_id = settings.entra_client_id
        self.client_secret = settings.entra_client_secret
        self._metadata: dict | None = None
        self._metadata_at = 0.0
        self._keys: dict[str, jwt.PyJWK] = {}
        self._keys_at = 0.0
        self._lock = threading.Lock()

    def _http(self) -> httpx.Client:
        return httpx.Client(transport=transport, timeout=15)

    def _get_json(self, url: str) -> dict:
        with self._http() as http:
            r = http.get(url)
            if r.status_code != 200:
                # e.g. 400 for an unknown tenant id
                raise EntraError(f"{url} lieferte HTTP {r.status_code}")
            return r.json()

    def metadata(self) -> dict:
        with self._lock:
            if self._metadata is None or time.monotonic() - self._metadata_at > _METADATA_TTL_S:
                url = AUTHORITY.format(tenant=self.tenant) + "/.well-known/openid-configuration"
                try:
                    meta = self._get_json(url)
                except (httpx.HTTPError, ValueError, EntraError) as exc:
                    raise EntraError(f"OpenID-Konfiguration von Entra nicht abrufbar ({exc}). "
                                     "Tenant-ID prüfen.") from exc
                if "{tenantid}" in meta.get("issuer", ""):
                    raise EntraError("LIGHTHOUSE_ENTRA_TENANT_ID muss eine konkrete Tenant-ID sein, "
                                     "nicht common/organizations.")
                self._metadata, self._metadata_at = meta, time.monotonic()
            return self._metadata

    def _signing_key(self, kid: str | None) -> jwt.PyJWK:
        with self._lock:
            key = self._keys.get(kid or "")
            stale = time.monotonic() - self._keys_at > _JWKS_MIN_REFRESH_S
            if key is not None or not stale:
                if key is None:
                    raise EntraError(f"Unbekannter Signaturschlüssel {kid!r}")
                return key
        try:
            jwks = self._get_json(self.metadata()["jwks_uri"])
        except (httpx.HTTPError, ValueError, EntraError) as exc:
            raise EntraError(f"Signaturschlüssel von Entra nicht abrufbar ({exc})") from exc
        keys = {}
        for data in jwks.get("keys", []):
            try:
                keys[data["kid"]] = jwt.PyJWK(data)
            except (jwt.PyJWKError, KeyError):  # unsupported key types
                continue
        with self._lock:
            self._keys, self._keys_at = keys, time.monotonic()
        if (kid or "") not in keys:
            raise EntraError(f"Unbekannter Signaturschlüssel {kid!r}")
        return keys[kid]

    def login_request(self, redirect_uri: str) -> LoginRequest:
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "response_mode": "query",
            "redirect_uri": redirect_uri,
            "scope": SCOPES,
            "state": state,
            "nonce": nonce,
            "code_challenge": _pkce_challenge(verifier),
            "code_challenge_method": "S256",
        }
        url = self.metadata()["authorization_endpoint"] + "?" + urlencode(params)
        return LoginRequest(url=url, state=state, nonce=nonce, verifier=verifier)

    def redeem_code(self, code: str, redirect_uri: str, verifier: str, nonce: str) -> dict:
        """Exchange the authorization code and return the validated ID token claims."""
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "scope": SCOPES,
        }
        try:
            with self._http() as http:
                r = http.post(self.metadata()["token_endpoint"], data=data)
        except httpx.HTTPError as exc:
            raise EntraError(f"Entra-Token-Endpunkt nicht erreichbar: {exc}") from exc
        if r.status_code != 200:
            try:
                body = r.json()
                detail = f"{body.get('error')}: {body.get('error_description', '')}".splitlines()[0]
            except ValueError:
                detail = f"HTTP {r.status_code}"
            raise EntraError(f"Code-Einlösung fehlgeschlagen ({detail})")
        id_token = r.json().get("id_token")
        if not id_token:
            raise EntraError("Entra hat kein ID-Token geliefert.")
        return self.validate_id_token(id_token, nonce)

    def validate_id_token(self, id_token: str, nonce: str) -> dict:
        try:
            header = jwt.get_unverified_header(id_token)
            key = self._signing_key(header.get("kid"))
            claims = jwt.decode(
                id_token, key=key, algorithms=["RS256"], audience=self.client_id,
                issuer=self.metadata()["issuer"], leeway=120,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
            )
        except jwt.PyJWTError as exc:
            raise EntraError(f"ID-Token ungültig: {exc}") from exc
        if not secrets.compare_digest(str(claims.get("nonce")), nonce):
            raise EntraError("ID-Token ungültig: nonce passt nicht")
        return claims


_clients: dict[tuple[str, str, str], EntraClient] = {}
_clients_lock = threading.Lock()


def get_client(settings: Settings) -> EntraClient:
    key = (settings.entra_tenant_id, settings.entra_client_id, settings.entra_client_secret)
    with _clients_lock:
        if key not in _clients:
            _clients[key] = EntraClient(settings)
        return _clients[key]


def reset_clients() -> None:
    with _clients_lock:
        _clients.clear()

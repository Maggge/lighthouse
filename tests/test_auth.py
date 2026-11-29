import json
import time
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlmodel import Session, select

from lighthouse.config import get_settings
from lighthouse.models import User, UserSession, utcnow
from lighthouse.services import auth, entra

CSRF = {"X-Requested-With": "lighthouse"}
PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def fresh_throttle(monkeypatch):
    monkeypatch.setattr(auth, "login_throttle", auth.LoginThrottle())


@pytest.fixture
def make_user(engine):
    def make(username, role="viewer", password=PASSWORD, source="local", **kw):
        with Session(engine) as s:
            user = User(username=username, role=role, auth_source=source,
                        password_hash=auth.hash_password(password) if source == "local" else None, **kw)
            s.add(user)
            s.commit()
            s.refresh(user)
            return user
    return make


def login(client, username, password=PASSWORD):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password}, headers=CSRF)


def test_password_hashing():
    stored = auth.hash_password("geheim-geheim")
    assert stored.startswith("scrypt$32768$8$1$")
    assert auth.verify_password("geheim-geheim", stored)
    assert not auth.verify_password("geheim-geheiM", stored)
    assert not auth.verify_password("x", "garbage")
    assert not auth.verify_password("x", None)
    assert auth.password_problem("kurz") and auth.password_problem("markus1234", "Markus1234")
    assert auth.password_problem(PASSWORD, "markus") is None


def test_config_reports_setup(client, make_user):
    assert client.get("/api/v1/auth/config").json() == {"local_login": True, "entra": False, "setup_required": True}
    make_user("markus", role="admin")
    assert client.get("/api/v1/auth/config").json()["setup_required"] is False


def test_local_login_session_and_logout(client, make_user):
    make_user("markus", role="admin", display_name="Markus")
    assert client.get("/api/v1/summary").status_code == 401

    assert login(client, "markus", "falsch-falsch").status_code == 401
    assert login(client, "nobody").status_code == 401
    # CSRF header is required for the login as well
    r = client.post("/api/v1/auth/login", json={"username": "markus", "password": PASSWORD})
    assert r.status_code == 403

    r = login(client, " Markus ")  # normalized
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "markus" and r.json()["auth_method"] == "local"
    cookie = r.headers["set-cookie"]
    assert "lighthouse_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    assert "Secure" not in cookie  # plain http test client

    assert client.get("/api/v1/summary").status_code == 200
    me = client.get("/api/v1/auth/me").json()
    assert me["display_name"] == "Markus" and me["role"] == "admin"

    assert client.post("/api/v1/auth/logout", headers=CSRF).status_code == 204
    assert client.get("/api/v1/summary").status_code == 401


def test_cookie_requests_need_csrf_header_for_writes(client, make_user, agent_headers, report):
    make_user("markus", role="admin")
    login(client, "markus")
    host_id = client.post("/api/v1/agent/scan", json=report, headers=agent_headers).json()["host_id"]
    assert client.post(f"/api/v1/hosts/{host_id}/revoke-token").status_code == 403
    assert client.post(f"/api/v1/hosts/{host_id}/revoke-token", headers=CSRF).status_code == 200


def test_viewer_is_read_only(client, make_user, admin, agent_headers, report):
    make_user("viewer1")
    host_id = client.post("/api/v1/agent/scan", json=report, headers=agent_headers).json()["host_id"]
    login(client, "viewer1")
    assert client.get(f"/api/v1/hosts/{host_id}/packages").status_code == 200
    assert client.post(f"/api/v1/hosts/{host_id}/revoke-token", headers=CSRF).status_code == 403
    assert client.delete(f"/api/v1/hosts/{host_id}", headers=CSRF).status_code == 403
    assert client.patch("/api/v1/subnets/1", json={"name": "x"}, headers=CSRF).status_code == 403
    assert client.get("/api/v1/users").status_code == 403
    # the API token still has admin rights
    assert client.get("/api/v1/users", headers=admin).status_code == 200


def test_inactive_user_and_expired_session(client, engine, make_user):
    user = make_user("markus", role="admin")
    make_user("old", is_active=False)
    assert login(client, "old").status_code == 401

    assert login(client, "markus").status_code == 200
    with Session(engine) as s:
        sess = s.exec(select(UserSession).where(UserSession.user_id == user.id)).one()
        sess.expires_at = utcnow() - timedelta(seconds=1)
        s.add(sess)
        s.commit()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_session_sliding_expiry(client, engine, make_user, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_SESSION_IDLE_MINUTES", "30")
    get_settings.cache_clear()
    user = make_user("markus")
    login(client, "markus")
    with Session(engine) as s:
        sess = s.exec(select(UserSession).where(UserSession.user_id == user.id)).one()
        assert timedelta(minutes=29) < sess.expires_at - sess.created_at <= timedelta(minutes=30)
        sess.last_seen = sess.created_at = utcnow() - timedelta(minutes=20)
        s.add(sess)
        s.commit()
    assert client.get("/api/v1/auth/me").status_code == 200
    with Session(engine) as s:
        sess = s.exec(select(UserSession).where(UserSession.user_id == user.id)).one()
        assert sess.expires_at > utcnow() + timedelta(minutes=29)


def test_login_throttle(client, make_user):
    make_user("markus")
    for _ in range(10):
        assert login(client, "markus", "falsch-falsch").status_code == 401
    assert login(client, "markus").status_code == 429


def test_change_own_password(client, make_user):
    make_user("markus")
    login(client, "markus")
    other = client.__class__(client.app)
    assert login(other, "markus").status_code == 200

    body = {"current_password": "falsch-falsch", "new_password": "ein neues passwort"}
    assert client.post("/api/v1/auth/password", json=body, headers=CSRF).status_code == 400
    body = {"current_password": PASSWORD, "new_password": "kurz"}
    assert client.post("/api/v1/auth/password", json=body, headers=CSRF).status_code == 400
    body = {"current_password": PASSWORD, "new_password": "ein neues passwort"}
    assert client.post("/api/v1/auth/password", json=body, headers=CSRF).status_code == 204

    assert client.get("/api/v1/auth/me").status_code == 200  # this session stays
    assert other.get("/api/v1/auth/me").status_code == 401  # other sessions are logged out
    assert login(other, "markus", "ein neues passwort").status_code == 200


def test_user_management(client, make_user):
    me = make_user("markus", role="admin")
    login(client, "markus")

    r = client.post("/api/v1/users", json={"username": "Anna", "password": "kurz"}, headers=CSRF)
    assert r.status_code == 400 and "10 Zeichen" in r.json()["detail"]
    r = client.post("/api/v1/users", json={"username": "Anna", "password": PASSWORD, "email": "anna@example.org"},
                    headers=CSRF)
    assert r.status_code == 201, r.text
    anna = r.json()
    assert anna["username"] == "anna" and anna["role"] == "viewer" and "password_hash" not in anna
    assert client.post("/api/v1/users", json={"username": "anna", "password": PASSWORD},
                       headers=CSRF).status_code == 409
    r = client.post("/api/v1/users", json={"username": "max@example.org", "auth_source": "entra", "password": "x"},
                    headers=CSRF)
    assert r.status_code == 400
    r = client.post("/api/v1/users", json={"username": "max@example.org", "auth_source": "entra", "role": "admin"},
                    headers=CSRF)
    assert r.status_code == 201

    users = client.get("/api/v1/users").json()
    assert [u["username"] for u in users] == ["anna", "markus", "max@example.org"]
    assert next(u for u in users if u["username"] == "markus")["sessions"] == 1

    # anna logs in, gets deactivated -> logged out
    anna_client = client.__class__(client.app)
    assert login(anna_client, "anna").status_code == 200
    r = client.patch(f"/api/v1/users/{anna['id']}", json={"is_active": False, "email": ""}, headers=CSRF)
    assert r.json()["is_active"] is False and r.json()["email"] is None
    assert anna_client.get("/api/v1/auth/me").status_code == 401

    # admin password reset
    r = client.patch(f"/api/v1/users/{anna['id']}", json={"is_active": True, "password": "neues passwort!"},
                     headers=CSRF)
    assert r.status_code == 200
    assert login(anna_client, "anna", "neues passwort!").status_code == 200

    assert client.delete(f"/api/v1/users/{anna['id']}", headers=CSRF).status_code == 204
    assert anna_client.get("/api/v1/auth/me").status_code == 401

    # lockout protection
    r = client.patch(f"/api/v1/users/{me.id}", json={"role": "viewer"}, headers=CSRF)
    assert r.status_code == 400
    assert client.delete(f"/api/v1/users/{me.id}", headers=CSRF).status_code == 400


def test_last_admin_cannot_be_removed(client, make_user, admin):
    only = make_user("markus", role="admin")
    r = client.patch(f"/api/v1/users/{only.id}", json={"is_active": False}, headers=admin)
    assert r.status_code == 400 and "mindestens ein aktiver Admin" in r.json()["detail"]
    assert client.delete(f"/api/v1/users/{only.id}", headers=admin).status_code == 400
    second = make_user("anna", role="admin")
    assert client.patch(f"/api/v1/users/{only.id}", json={"role": "viewer"}, headers=admin).status_code == 200
    assert client.delete(f"/api/v1/users/{second.id}", headers=admin).status_code == 400


def test_cli(engine, capsys, monkeypatch):
    import io

    from lighthouse import cli, db

    db.set_engine(engine)
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    cli.main(["create-user", "Markus", "--password-stdin"])
    cli.main(["create-user", "max@example.org", "--entra", "--role", "viewer"])
    cli.main(["list-users"])
    out = capsys.readouterr().out
    assert "markus" in out and "admin" in out and "entra" in out
    with Session(engine) as s:
        user = s.exec(select(User).where(User.username == "markus")).one()
        assert auth.verify_password(PASSWORD, user.password_hash)
    with pytest.raises(SystemExit):
        cli.main(["create-user", "markus", "--password-stdin"])


# ---------------------------------------------------------------------------- Entra ID

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"


class FakeEntra:
    """Minimal Microsoft identity platform: discovery, JWKS, token endpoint."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims = {}
        self.nonce = None
        self.token_requests = []
        self.audience = CLIENT_ID

    def id_token(self):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": self.audience, "sub": "sub-1", "iat": now, "exp": now + 3600,
                  "nonce": self.nonce, "tid": TENANT, "oid": "oid-max",
                  "preferred_username": "Max.Muster@example.org", "name": "Max Muster"}
        claims.update(self.claims)
        return jwt.encode({k: v for k, v in claims.items() if v is not None}, self.key, algorithm="RS256",
                          headers={"kid": "k1"})

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": ISSUER,
                "authorization_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/authorize",
                "token_endpoint": f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
                "jwks_uri": f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys",
            })
        if url.endswith("/keys"):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
            return httpx.Response(200, json={"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]})
        if url.endswith("/token"):
            form = parse_qs(request.content.decode())
            self.token_requests.append(form)
            if form["code"] != ["good-code"]:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "AADSTS70008: expired"})
            return httpx.Response(200, json={"id_token": self.id_token(), "access_token": "x"})
        return httpx.Response(404)


@pytest.fixture
def fake_entra(client, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_ENTRA_TENANT_ID", TENANT)
    monkeypatch.setenv("LIGHTHOUSE_ENTRA_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("LIGHTHOUSE_ENTRA_CLIENT_SECRET", "s3cret")
    get_settings.cache_clear()
    fake = FakeEntra()
    monkeypatch.setattr(entra, "transport", httpx.MockTransport(fake.handler))
    entra.reset_clients()
    yield fake
    entra.reset_clients()


def sso(client, fake, code="good-code", state=None, next_path="/hosts"):
    r = client.get("/api/v1/auth/entra/login", params={"next": next_path}, follow_redirects=False)
    assert r.status_code == 303
    params = parse_qs(urlparse(r.headers["location"]).query)
    fake.nonce = params["nonce"][0]
    r = client.get("/api/v1/auth/entra/callback",
                   params={"code": code, "state": state or params["state"][0]}, follow_redirects=False)
    assert r.status_code == 303
    return r


def login_error(response):
    location = response.headers["location"]
    return parse_qs(urlparse(location).query).get("login_error", [None])[0]


def test_entra_login_url(client, fake_entra):
    assert client.get("/api/v1/auth/config").json()["entra"] is True
    r = client.get("/api/v1/auth/entra/login", follow_redirects=False)
    url = urlparse(r.headers["location"])
    params = parse_qs(url.query)
    assert url.netloc == "login.microsoftonline.com" and url.path.endswith("/oauth2/v2.0/authorize")
    assert params["client_id"] == [CLIENT_ID] and params["code_challenge_method"] == ["S256"]
    assert params["redirect_uri"] == ["http://testserver/api/v1/auth/entra/callback"]
    assert "lighthouse_oidc=" in r.headers["set-cookie"]


def test_entra_precreated_user(client, fake_entra, make_user):
    # default (role source local, no default role): unknown users are refused
    r = sso(client, fake_entra)
    assert "nicht freigeschaltet" in login_error(r)
    assert client.get("/api/v1/auth/me").status_code == 401

    make_user("max.muster@example.org", role="admin", source="entra")
    r = sso(client, fake_entra)
    assert login_error(r) is None
    assert r.headers["location"] == "../../../../ui/#/hosts"
    me = client.get("/api/v1/auth/me").json()
    assert me["username"] == "max.muster@example.org" and me["role"] == "admin"
    assert me["display_name"] == "Max Muster" and me["auth_method"] == "entra"
    # PKCE verifier and secret are sent to the token endpoint
    form = fake_entra.token_requests[-1]
    assert form["client_secret"] == ["s3cret"] and len(form["code_verifier"][0]) >= 43

    # second login finds the user by oid, even if the UPN changed
    fake_entra.claims = {"preferred_username": "max.neu@example.org"}
    client.cookies.clear()
    assert login_error(sso(client, fake_entra)) is None
    assert client.get("/api/v1/auth/me").json()["username"] == "max.muster@example.org"


def test_entra_default_role_creates_user(client, fake_entra, monkeypatch, engine):
    monkeypatch.setenv("LIGHTHOUSE_ENTRA_DEFAULT_ROLE", "viewer")
    get_settings.cache_clear()
    assert login_error(sso(client, fake_entra)) is None
    with Session(engine) as s:
        user = s.exec(select(User)).one()
        assert (user.username, user.role, user.auth_source, user.entra_oid) == \
            ("max.muster@example.org", "viewer", "entra", "oid-max")
        assert user.password_hash is None


def test_entra_roles_from_claims(client, fake_entra, monkeypatch, make_user):
    monkeypatch.setenv("LIGHTHOUSE_ENTRA_ROLE_SOURCE", "claims")
    get_settings.cache_clear()
    assert "keine Lighthouse-Rolle" in login_error(sso(client, fake_entra))

    fake_entra.claims = {"roles": ["Lighthouse.Viewer", "Lighthouse.Admin"]}
    assert login_error(sso(client, fake_entra)) is None
    assert client.get("/api/v1/auth/me").json()["role"] == "admin"

    # role removed in Entra -> downgraded on the next login
    fake_entra.claims = {"roles": ["Lighthouse.Viewer"]}
    client.cookies.clear()
    sso(client, fake_entra)
    assert client.get("/api/v1/auth/me").json()["role"] == "viewer"


def test_entra_rejects_bad_responses(client, fake_entra, make_user):
    make_user("max.muster@example.org", source="entra")
    assert "state" in login_error(sso(client, fake_entra, state="forged"))
    assert "invalid_grant" in login_error(sso(client, fake_entra, code="stale"))

    fake_entra.audience = "someone-else"
    assert "ID-Token ungültig" in login_error(sso(client, fake_entra))
    fake_entra.audience = CLIENT_ID

    fake_entra.claims = {"nonce": "replayed"}
    assert "nonce" in login_error(sso(client, fake_entra))
    fake_entra.claims = {"iss": "https://login.microsoftonline.com/other-tenant/v2.0"}
    assert "ID-Token ungültig" in login_error(sso(client, fake_entra))

    # without the flow cookie (other browser / expired)
    r = client.get("/api/v1/auth/entra/callback", params={"code": "good-code", "state": "x"},
                   follow_redirects=False)
    assert "abgelaufen" in login_error(r)
    r = client.get("/api/v1/auth/entra/callback", params={"error": "access_denied",
                                                          "error_description": "AADSTS50105: not assigned\nTrace"},
                   follow_redirects=False)
    assert login_error(r) == "Microsoft-Anmeldung abgebrochen: AADSTS50105: not assigned"
    assert client.get("/api/v1/auth/me").status_code == 401


def test_entra_does_not_take_over_local_account(client, fake_entra, make_user):
    make_user("max.muster@example.org", role="admin")  # local account with password
    assert "lokaler Benutzer" in login_error(sso(client, fake_entra))


def test_entra_disabled_user(client, fake_entra, make_user):
    make_user("max.muster@example.org", source="entra", is_active=False)
    assert "deaktiviert" in login_error(sso(client, fake_entra))


def test_entra_not_configured(client):
    assert client.get("/api/v1/auth/entra/login", follow_redirects=False).status_code == 404

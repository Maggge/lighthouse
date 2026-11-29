"""Users, passwords and browser sessions."""

import base64
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from sqlmodel import Session, delete, func, select

from ..config import Settings
from ..models import AuthSource, Role, User, UserSession, as_utc, utcnow

# ---------------------------------------------------------------------------- passwords

# scrypt: memory-hard, in the standard library. n=2^15, r=8 -> 32 MiB, ~50-100 ms per hash.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
PASSWORD_MIN_LENGTH = 10
PASSWORD_MAX_LENGTH = 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * 1024 * 1024, dklen=32)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str | None) -> bool:
    try:
        algo, n, r, p, salt, digest = (stored or "").split("$")
        if algo != "scrypt":
            return False
        return hmac.compare_digest(_scrypt(password, _unb64(salt), int(n), int(r), int(p)), _unb64(digest))
    except (ValueError, TypeError):
        return False


# Verified for unknown users too, so the response time does not reveal whether a user exists.
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def password_problem(password: str, username: str | None = None) -> str | None:
    """German error text for the UI, or None if the password is acceptable."""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Das Passwort muss mindestens {PASSWORD_MIN_LENGTH} Zeichen lang sein."
    if len(password) > PASSWORD_MAX_LENGTH:
        return "Das Passwort ist zu lang."
    if username and password.lower() == username.lower():
        return "Das Passwort darf nicht dem Benutzernamen entsprechen."
    return None


USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@+-]{0,254}$")


def normalize_username(username: str) -> str:
    return username.strip().lower()


# ---------------------------------------------------------------------------- login throttling


class LoginThrottle:
    """Failed logins per username and per client address in a sliding window (in memory,
    per server process: with several workers each one counts separately)."""

    def __init__(self, per_user: int = 10, per_ip: int = 50, window_s: int = 15 * 60):
        self.limits = {"user": per_user, "ip": per_ip}
        self.window_s = window_s
        self._failures: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: tuple[str, str], now: float) -> deque[float]:
        q = self._failures.setdefault(key, deque())
        while q and q[0] < now - self.window_s:
            q.popleft()
        return q

    def blocked(self, username: str, ip: str | None) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._recent(("user", username), now)) >= self.limits["user"]:
                return True
            return bool(ip) and len(self._recent(("ip", ip), now)) >= self.limits["ip"]

    def failed(self, username: str, ip: str | None) -> None:
        now = time.monotonic()
        with self._lock:
            self._recent(("user", username), now).append(now)
            if ip:
                self._recent(("ip", ip), now).append(now)
            if len(self._failures) > 10_000:  # forget idle keys
                for key in [k for k, q in self._failures.items() if not q]:
                    del self._failures[key]

    def succeeded(self, username: str) -> None:
        with self._lock:
            self._failures.pop(("user", username), None)


login_throttle = LoginThrottle()


def authenticate_local(session: Session, username: str, password: str) -> User | None:
    user = session.exec(select(User).where(User.username == normalize_username(username))).first()
    if user is None or user.auth_source != AuthSource.LOCAL or not user.password_hash:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash) or not user.is_active:
        return None
    return user


# ---------------------------------------------------------------------------- sessions

SESSION_COOKIE = "lighthouse_session"
# Write last_seen at most this often, not on every request.
_TOUCH_INTERVAL = timedelta(minutes=1)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _expiry(created_at: datetime, last_seen: datetime, settings: Settings) -> datetime:
    return min(created_at + timedelta(hours=settings.session_max_hours),
               last_seen + timedelta(minutes=settings.session_idle_minutes))


def create_session(session: Session, user: User, method: str, settings: Settings,
                   ip: str | None = None, user_agent: str | None = None) -> str:
    """Create a browser session and return the cookie value (only time it exists in clear)."""
    now = utcnow()
    session.exec(delete(UserSession).where(UserSession.expires_at < now))
    token = secrets.token_urlsafe(32)
    session.add(UserSession(
        user_id=user.id, token_hash=hash_session_token(token), auth_method=method,
        created_at=now, last_seen=now, expires_at=_expiry(now, now, settings),
        ip_address=(ip or "")[:64] or None, user_agent=(user_agent or "")[:255] or None,
    ))
    user.last_login = now
    session.add(user)
    session.commit()
    return token


def lookup_session(session: Session, token: str, settings: Settings) -> tuple[User, UserSession] | None:
    row = session.exec(
        select(User, UserSession)
        .join(UserSession, UserSession.user_id == User.id)
        .where(UserSession.token_hash == hash_session_token(token))
    ).first()
    if row is None:
        return None
    user, user_session = row
    now = utcnow()
    if as_utc(user_session.expires_at) <= now or not user.is_active:
        return None
    if now - as_utc(user_session.last_seen) >= _TOUCH_INTERVAL:
        user_session.last_seen = now
        user_session.expires_at = _expiry(as_utc(user_session.created_at), now, settings)
        session.add(user_session)
        session.commit()
    return user, user_session


def end_session(session: Session, token: str) -> None:
    session.exec(delete(UserSession).where(UserSession.token_hash == hash_session_token(token)))
    session.commit()


def end_user_sessions(session: Session, user_id: int, keep_token_hash: str | None = None) -> int:
    stmt = delete(UserSession).where(UserSession.user_id == user_id)
    if keep_token_hash:
        stmt = stmt.where(UserSession.token_hash != keep_token_hash)
    result = session.exec(stmt)
    return result.rowcount or 0


def other_active_admins(session: Session, user_id: int | None) -> int:
    stmt = select(func.count()).select_from(User).where(User.role == Role.ADMIN, User.is_active)
    if user_id is not None:
        stmt = stmt.where(User.id != user_id)
    return session.exec(stmt).one()


# ---------------------------------------------------------------------------- Entra users


class LoginRefused(Exception):
    """SSO login is valid but the user may not use Lighthouse. Message is shown in the UI."""


def _role_from_claims(claims: dict, settings: Settings) -> str | None:
    roles = set(claims.get("roles") or [])
    if settings.entra_admin_role in roles:
        return Role.ADMIN
    if settings.entra_viewer_role in roles:
        return Role.VIEWER
    return None


def entra_user(session: Session, claims: dict, settings: Settings) -> User:
    """Find, link or create the Lighthouse user for validated Entra ID token claims."""
    oid = claims.get("oid")
    if not oid:
        raise LoginRefused("Das Entra-Token enthält keine Objekt-ID (oid).")
    upn = normalize_username(claims.get("preferred_username") or claims.get("upn") or claims.get("email") or "")

    user = session.exec(select(User).where(User.entra_oid == oid)).first()
    if user is None and upn:
        # pre-created by an admin (only Entra accounts: never take over a local password account)
        candidate = session.exec(select(User).where(User.username == upn)).first()
        if candidate is not None:
            if candidate.auth_source != AuthSource.ENTRA:
                raise LoginRefused(f"Der Benutzername {upn} ist bereits als lokaler Benutzer vergeben.")
            if candidate.entra_oid is None:
                user = candidate

    if settings.entra_role_source == "claims":
        role = _role_from_claims(claims, settings)
        if role is None:
            raise LoginRefused("Dir ist in Entra keine Lighthouse-Rolle zugewiesen.")
    else:
        role = user.role if user is not None else (settings.entra_default_role or None)
        if role is None:
            raise LoginRefused("Dein Konto ist für Lighthouse nicht freigeschaltet. Bitte einen Admin fragen.")

    if user is None:
        if not upn or not USERNAME_RE.match(upn):
            raise LoginRefused("Das Entra-Token enthält keinen verwendbaren Benutzernamen.")
        if session.exec(select(User).where(User.username == upn)).first() is not None:
            raise LoginRefused(f"Der Benutzername {upn} ist bereits vergeben.")
        user = User(username=upn, auth_source=AuthSource.ENTRA)
    if not user.is_active:
        raise LoginRefused("Dein Lighthouse-Konto ist deaktiviert.")

    user.entra_oid = oid
    user.entra_tid = claims.get("tid")
    user.role = role
    user.display_name = claims.get("name") or user.display_name
    user.email = claims.get("email") or (upn if "@" in upn else None) or user.email
    session.add(user)
    session.flush()
    return user

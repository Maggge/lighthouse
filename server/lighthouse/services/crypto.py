"""Encryption of secrets stored in the database (webhook tokens, passwords).

Values are stored as ``enc:v1:<Fernet token>``. The key comes from LIGHTHOUSE_SECRET_KEY or,
if that is empty, from LIGHTHOUSE_SECRET_KEY_FILE (created on first use)."""

from __future__ import annotations

import os
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from ..config import get_settings

PREFIX = "enc:v1:"
MASK = "••••••"
_lock = threading.Lock()
_cache: dict[str, Fernet] = {}


class SecretError(RuntimeError):
    pass


def _key() -> bytes:
    settings = get_settings()
    if settings.secret_key:
        return settings.secret_key.encode()
    path = Path(settings.secret_key_file)
    with _lock:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(Fernet.generate_key() + b"\n")
        return path.read_bytes().strip()


def _fernet() -> Fernet:
    key = _key()
    cache_key = key.decode()
    if cache_key not in _cache:
        try:
            _cache[cache_key] = Fernet(key)
        except ValueError as exc:
            raise SecretError("LIGHTHOUSE_SECRET_KEY ist kein gültiger Fernet-Schlüssel") from exc
    return _cache[cache_key]


def encrypt(value: str) -> str:
    return PREFIX + _fernet().encrypt(value.encode()).decode()


def decrypt(value: str | None) -> str | None:
    if value is None or not value.startswith(PREFIX):
        return value
    try:
        return _fernet().decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise SecretError("Geheimnis kann nicht entschlüsselt werden (anderer LIGHTHOUSE_SECRET_KEY?)") from exc


def is_encrypted(value: str | None) -> bool:
    return bool(value) and value.startswith(PREFIX)

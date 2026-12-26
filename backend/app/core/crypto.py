"""Encryption of stored secrets and hashing of tokens.

Keys are derived from ``LEUCHTFEUER_SECRET_KEY`` with HKDF. Secrets in the database are encrypted with
Fernet (AES-128-CBC + HMAC-SHA256); previous keys from ``LEUCHTFEUER_PREVIOUS_SECRET_KEYS`` can still
decrypt so the key can be rotated (``python -m app rotate-secrets``).

Tokens and capability keys are random (32 bytes), so a plain SHA-256 of the value identifies them without
making a stolen database useful; their hashes do not depend on the secret key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import get_settings


def _derive(secret: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"leuchtfeuer/v1", info=info).derive(secret.encode())


@lru_cache
def _fernet() -> MultiFernet:
    s = get_settings()
    keys = [s.secret_key, *s.previous_keys]
    return MultiFernet([Fernet(base64.urlsafe_b64encode(_derive(k, b"settings-encryption"))) for k in keys])


@lru_cache
def _mac_key(purpose: bytes) -> bytes:
    return _derive(get_settings().secret_key, b"mac:" + purpose)


def mac(purpose: bytes, value: str) -> str:
    """A keyed hash of ``value`` for ``purpose`` (hex HMAC-SHA256 with a key derived from the secret key), e.g. the
    CSRF token of a session."""
    return hmac.new(_mac_key(purpose), value.encode(), hashlib.sha256).hexdigest()


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:  # pragma: no cover - defensive
        raise ValueError("cannot decrypt secret; was LEUCHTFEUER_SECRET_KEY changed?") from exc


def rotate(token: str) -> str:
    return _fernet().rotate(token.encode()).decode()


def encrypt_json(value: Any) -> str:
    return encrypt(json.dumps(value))


def decrypt_json(token: str) -> Any:
    return json.loads(decrypt(token))


def hash_token(token: str) -> str:
    """The stored form of a token or capability key: hex SHA-256 of its value."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()

"""At-rest encryption (AES-256-GCM) and token helpers shared across features."""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import logging
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.infrastructure.config import settings

logger = logging.getLogger(__name__)

_DEV_ENCRYPTION_KEY = "insecure-development-encryption-key"
_NONCE_SIZE = 12
# Ciphertext layout: version (1 byte) || nonce (12) || AES-256-GCM ciphertext + tag.
# Version 1: HKDF-SHA256 key, caller-supplied associated data (AAD).
_FORMAT_V1 = b"\x01"
_HKDF_SALT = b"authelia-py storage encryption"
_HKDF_INFO = b"aes-256-gcm key v1"


class DecryptionError(Exception):
    """Ciphertext could not be decrypted (wrong key or tampered data)."""


@functools.lru_cache(maxsize=16)
def _derive_key(secret: str) -> bytes:
    """AES-256 key from the configured secret: HKDF-SHA256 with a fixed purpose label.

    Not a password KDF: STORAGE_ENCRYPTION_KEY is meant to be random
    (``authelia-py crypto rand``).
    """
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=_HKDF_SALT, info=_HKDF_INFO)
    return hkdf.derive(secret.encode())


def _legacy_key(secret: str) -> bytes:
    """Pre-v1 values: key = SHA-256(secret), no version byte, no AAD."""
    return hashlib.sha256(secret.encode()).digest()


def column_aad(column: str, row_key: str) -> bytes:
    """Associated data binding a ciphertext to its column and row: a value copied
    to another row or column no longer decrypts."""
    return f"{column}\x00{row_key}".encode()


def storage_secret() -> str:
    """The configured STORAGE_ENCRYPTION_KEY (development falls back to a fixed key)."""
    secret = settings.storage_encryption_key.get_secret_value()
    # Production refuses to boot without a key (config validator). Dev falls back.
    return secret or _DEV_ENCRYPTION_KEY


def encrypt_with(secret: str, plaintext: bytes, *, aad: bytes) -> bytes:
    nonce = os.urandom(_NONCE_SIZE)
    body = AESGCM(_derive_key(secret)).encrypt(nonce, plaintext, aad)
    return _FORMAT_V1 + nonce + body


def _decrypt_v1(secret: str, ciphertext: bytes, aad: bytes) -> bytes | None:
    if ciphertext[:1] != _FORMAT_V1:
        return None
    nonce = ciphertext[1 : 1 + _NONCE_SIZE]
    body = ciphertext[1 + _NONCE_SIZE :]
    try:
        return AESGCM(_derive_key(secret)).decrypt(nonce, body, aad)
    except InvalidTag, ValueError:
        return None


def _decrypt_legacy(secret: str, ciphertext: bytes) -> bytes | None:
    nonce, body = ciphertext[:_NONCE_SIZE], ciphertext[_NONCE_SIZE:]
    try:
        return AESGCM(_legacy_key(secret)).decrypt(nonce, body, None)
    except InvalidTag, ValueError:
        return None


def decrypt_with(
    secret: str, ciphertext: bytes, *, aad: bytes, allow_legacy: bool = False
) -> bytes:
    """Decrypt a v1 value. ``allow_legacy`` also accepts the pre-v1 format; only the
    key check, rotation and upgrade paths use it (legacy values carry no AAD, so the
    serving path must not accept them)."""
    plaintext = _decrypt_v1(secret, ciphertext, aad)
    if plaintext is None and allow_legacy:
        plaintext = _decrypt_legacy(secret, ciphertext)
    if plaintext is None:
        raise DecryptionError("unable to decrypt stored value")
    return plaintext


def is_legacy(secret: str, ciphertext: bytes, aad: bytes) -> bool:
    """True when ``ciphertext`` decrypts only in the pre-v1 format."""
    return (
        _decrypt_v1(secret, ciphertext, aad) is None
        and _decrypt_legacy(secret, ciphertext) is not None
    )


def encrypt(plaintext: bytes, *, aad: bytes) -> bytes:
    return encrypt_with(storage_secret(), plaintext, aad=aad)


def decrypt(ciphertext: bytes, *, aad: bytes) -> bytes:
    return decrypt_with(storage_secret(), ciphertext, aad=aad)


def random_token(nbytes: int = 32) -> str:
    """URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def random_code(length: int, alphabet: str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") -> str:
    """Human-friendly one-time code (no ambiguous characters)."""
    return "".join(secrets.choice(alphabet) for _ in range(length))


def token_digest(token: str, secret: str | None = None) -> str:
    """Stable lookup key for a bearer secret: stored instead of the secret itself.

    With ``secret`` an HMAC-SHA256 is used (OIDC tokens), otherwise plain SHA-256
    (high-entropy random tokens make a keyless digest safe for lookups).
    """
    if secret:
        return hmac.new(secret.encode(), token.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(token.encode()).hexdigest()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())

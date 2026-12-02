"""At-rest encryption (AES-256-GCM) and token helpers shared across features."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.infrastructure.config import settings

logger = logging.getLogger(__name__)

_DEV_ENCRYPTION_KEY = "insecure-development-encryption-key"
_NONCE_SIZE = 12


class DecryptionError(Exception):
    """Ciphertext could not be decrypted (wrong key or tampered data)."""


def _derive_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode()).digest()


def storage_secret() -> str:
    """The configured STORAGE_ENCRYPTION_KEY (development falls back to a fixed key)."""
    secret = settings.storage_encryption_key.get_secret_value()
    # Production refuses to boot without a key (config validator). Dev falls back.
    return secret or _DEV_ENCRYPTION_KEY


def encrypt_with(secret: str, plaintext: bytes) -> bytes:
    nonce = os.urandom(_NONCE_SIZE)
    return nonce + AESGCM(_derive_key(secret)).encrypt(nonce, plaintext, None)


def decrypt_with(secret: str, ciphertext: bytes) -> bytes:
    nonce, body = ciphertext[:_NONCE_SIZE], ciphertext[_NONCE_SIZE:]
    try:
        return AESGCM(_derive_key(secret)).decrypt(nonce, body, None)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("unable to decrypt stored value") from exc


def encrypt(plaintext: bytes) -> bytes:
    return encrypt_with(storage_secret(), plaintext)


def decrypt(ciphertext: bytes) -> bytes:
    return decrypt_with(storage_secret(), ciphertext)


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

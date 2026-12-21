"""Password hashing in modular-crypt formats.

Supported (verify): ``$argon2id$``/``$argon2i$`` (argon2-cffi), ``$2a$``/``$2b$``/``$2y$``
(bcrypt), ``$pbkdf2[-sha256|-sha512]$`` and ``$scrypt$`` (hashlib, passlib-compatible
layout), ``$5$``/``$6$`` SHA-crypt (libpass) and ``$plaintext$`` (only meant for OIDC
client secrets in development).
New hashes use the configured algorithm.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from passlib.hash import sha256_crypt, sha512_crypt

from app.infrastructure.config import PasswordHashingConfig

_PBKDF2_DIGESTS = {
    "pbkdf2": "sha1",
    "pbkdf2-sha256": "sha256",
    "pbkdf2-sha512": "sha512",
}


_SHA2CRYPT = {"5": sha256_crypt, "6": sha512_crypt}

# bcrypt only feeds the first 72 bytes of the password into the key schedule.
BCRYPT_MAX_BYTES = 72


class UnsupportedHashError(ValueError):
    """The stored hash uses an unknown/unsupported scheme."""


class PasswordTooLongError(ValueError):
    """The configured algorithm cannot hash a password this long (bcrypt: 72 bytes)."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        super().__init__(f"password exceeds {max_bytes} bytes")


def _ab64_encode(data: bytes) -> str:
    """passlib's "adapted base64": standard alphabet, '+' → '.', no padding."""
    return base64.b64encode(data).decode().rstrip("=").replace("+", ".")


def _ab64_decode(text: str) -> bytes:
    text = text.replace(".", "+")
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _argon2(config: PasswordHashingConfig) -> PasswordHasher:
    return PasswordHasher(
        time_cost=config.argon2_time_cost,
        memory_cost=config.argon2_memory_cost,
        parallelism=config.argon2_parallelism,
    )


def hash_password(password: str, config: PasswordHashingConfig) -> str:
    match config.algorithm:
        case "argon2":
            return _argon2(config).hash(password)
        case "bcrypt":
            # Refuse rather than truncate: a new password must count in full.
            secret = password.encode()
            if len(secret) > BCRYPT_MAX_BYTES:
                raise PasswordTooLongError(BCRYPT_MAX_BYTES)
            salt = bcrypt.gensalt(rounds=config.bcrypt_cost)
            return bcrypt.hashpw(secret, salt).decode()
        case "pbkdf2":
            salt = os.urandom(16)
            iterations = config.pbkdf2_iterations
            digest = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, iterations)
            return f"$pbkdf2-sha512${iterations}${_ab64_encode(salt)}${_ab64_encode(digest)}"
        case "scrypt":
            salt = os.urandom(16)
            ln, r, p = 16, 8, 1
            digest = hashlib.scrypt(
                password.encode(), salt=salt, n=2**ln, r=r, p=p, maxmem=2**28, dklen=32
            )
            return f"$scrypt$ln={ln},r={r},p={p}${_ab64_encode(salt)}${_ab64_encode(digest)}"
        case "sha2crypt":
            handler = (
                sha512_crypt if config.sha2crypt_variant == "sha512" else sha256_crypt
            )
            return handler.using(rounds=config.sha2crypt_iterations).hash(password)
    raise UnsupportedHashError(config.algorithm)  # pragma: no cover


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time check of ``password`` against a stored hash.

    Raises ``UnsupportedHashError`` for an unknown scheme (a configuration problem, not a
    wrong password).
    """
    if not encoded.startswith("$"):
        raise UnsupportedHashError("hash must be in modular crypt format")
    scheme = encoded[1:].split("$", 1)[0]
    if scheme.startswith("argon2"):
        try:
            return PasswordHasher().verify(encoded, password)
        except VerificationError:
            return False
        except InvalidHashError as exc:
            raise UnsupportedHashError("malformed argon2 hash") from exc
    if scheme in ("2a", "2b", "2y"):
        try:
            # bcrypt>=5 raises on >72 bytes instead of truncating. Existing hashes were
            # made from at most 72 bytes (older bcrypt, htpasswd and passlib truncated),
            # so compare the same prefix; otherwise a long password reads as a broken
            # hash (503) rather than a wrong password.
            return bcrypt.checkpw(
                password.encode()[:BCRYPT_MAX_BYTES], encoded.encode()
            )
        except ValueError as exc:
            raise UnsupportedHashError("malformed bcrypt hash") from exc
    if scheme in _PBKDF2_DIGESTS:
        try:
            _, _, iterations, salt, digest = encoded.split("$")
            expected = _ab64_decode(digest)
            actual = hashlib.pbkdf2_hmac(
                _PBKDF2_DIGESTS[scheme],
                password.encode(),
                _ab64_decode(salt),
                int(iterations),
                len(expected),
            )
        except ValueError as exc:
            raise UnsupportedHashError("malformed pbkdf2 hash") from exc
        return hmac.compare_digest(actual, expected)
    if scheme == "scrypt":
        try:
            _, _, params, salt, digest = encoded.split("$")
            values = dict(item.split("=") for item in params.split(","))
            expected = _ab64_decode(digest)
            actual = hashlib.scrypt(
                password.encode(),
                salt=_ab64_decode(salt),
                n=2 ** int(values["ln"]),
                r=int(values["r"]),
                p=int(values["p"]),
                maxmem=2**28,
                dklen=len(expected),
            )
        except (ValueError, KeyError) as exc:
            raise UnsupportedHashError("malformed scrypt hash") from exc
        return hmac.compare_digest(actual, expected)
    if scheme in _SHA2CRYPT:
        try:
            return _SHA2CRYPT[scheme].verify(password, encoded)
        except ValueError as exc:
            raise UnsupportedHashError("malformed sha2crypt hash") from exc
    if scheme == "plaintext":
        return hmac.compare_digest(encoded.split("$", 2)[2].encode(), password.encode())
    raise UnsupportedHashError(f"unsupported hash scheme {scheme!r}")


def verify_secret(secret: str, stored: str) -> bool:
    """Verify an OIDC client secret: hashed (``$…``) or plain text config value."""
    if stored.startswith("$"):
        return verify_password(secret, stored)
    return hmac.compare_digest(secret.encode(), stored.encode())

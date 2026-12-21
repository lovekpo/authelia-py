"""Storage encryption key lifecycle: verify at startup, report, and rotate.

A known plaintext encrypted with the storage key is kept in ``encryption_checks``.
Starting with a different key fails fast instead of silently breaking every TOTP login
(or worse, writing new secrets under a second key).
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from app.domain.encryption.repositories.encryption_repository import (
    EncryptionRepository,
)
from app.domain.encryption.schemas.encryption import (
    EncryptedColumnReportSchema,
    EncryptionReportSchema,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.crypto import (
    DecryptionError,
    column_aad,
    decrypt_with,
    encrypt_with,
    is_legacy,
)

logger = logging.getLogger(__name__)

CHECK_NAME = "storage_encryption_key"
CHECK_PLAINTEXT = b"authelia-py storage encryption check"
CHECK_AAD = column_aad("encryption_checks.value", CHECK_NAME)
MIN_KEY_LENGTH = 20


class EncryptionKeyMismatchError(Exception):
    """The configured key cannot decrypt the stored data."""


class InvalidEncryptionKeyError(ValueError):
    """The requested new key is not acceptable."""


def _decrypts(key: str, value: bytes, aad: bytes) -> bool:
    try:
        decrypt_with(key, value, aad=aad, allow_legacy=True)
    except DecryptionError:
        return False
    return True


def _reencrypt(old_key: str, new_key: str) -> Callable[[bytes, bytes], bytes]:
    def transform(value: bytes, aad: bytes) -> bytes:
        plaintext = decrypt_with(old_key, value, aad=aad, allow_legacy=True)
        return encrypt_with(new_key, plaintext, aad=aad)

    return transform


class EncryptionService:
    def __init__(self, repo: EncryptionRepository) -> None:
        self._repo = repo

    async def check(self, key: str) -> EncryptionReportSchema:
        stored = await self._repo.get_check(CHECK_NAME)
        matches = None
        if stored is not None:
            try:
                plaintext = decrypt_with(key, stored, aad=CHECK_AAD, allow_legacy=True)
                matches = plaintext == CHECK_PLAINTEXT
            except DecryptionError:
                matches = False
        columns = [
            EncryptedColumnReportSchema(
                column=column,
                total=len(values),
                invalid=sum(not _decrypts(key, v, aad) for v, aad in values),
                legacy=sum(is_legacy(key, v, aad) for v, aad in values),
            )
            for column, values in (await self._repo.encrypted_values()).items()
        ]
        return EncryptionReportSchema(key_matches_check=matches, columns=columns)

    async def ensure_key(self, key: str) -> None:
        """Startup guard. Records the check value on first use (after confirming the
        key decrypts whatever is already stored), and upgrades values still in the
        pre-v1 format (SHA-256 key, no AAD) in one transaction."""
        stored = await self._repo.get_check(CHECK_NAME)
        if stored is not None:
            if not _decrypts(key, stored, CHECK_AAD):
                raise EncryptionKeyMismatchError(
                    "STORAGE_ENCRYPTION_KEY does not match the key this database was "
                    "encrypted with. Restore the previous key, or rotate it with "
                    "`authelia-py storage encryption change-key`."
                )
            if not is_legacy(key, stored, CHECK_AAD):
                return  # v1 check value: every value was upgraded with it
        report = await self.check(key)
        broken = [c for c in report.columns if c.invalid]
        if broken:
            details = ", ".join(f"{c.column}: {c.invalid}/{c.total}" for c in broken)
            raise EncryptionKeyMismatchError(
                f"STORAGE_ENCRYPTION_KEY cannot decrypt stored data ({details})."
            )
        counts = await self._repo.rewrite_all(
            _reencrypt(key, key),
            CHECK_NAME,
            encrypt_with(key, CHECK_PLAINTEXT, aad=CHECK_AAD),
            utcnow(),
        )
        if stored is None:
            logger.info("storage encryption check value recorded")
        else:
            logger.warning("storage encryption upgraded to format v1 (%s)", counts)

    async def change_key(self, old_key: str, new_key: str) -> dict[str, int]:
        """Re-encrypt every encrypted value with ``new_key`` in one transaction."""
        if len(new_key) < MIN_KEY_LENGTH:
            raise InvalidEncryptionKeyError(
                f"the new key must be at least {MIN_KEY_LENGTH} characters"
            )
        if new_key == old_key:
            raise InvalidEncryptionKeyError("the new key equals the current key")
        report = await self.check(old_key)
        if not report.valid:
            raise EncryptionKeyMismatchError(
                "the current key cannot decrypt all stored data; refusing to rotate "
                "(run `authelia-py storage encryption check`)"
            )
        counts = await self._repo.rewrite_all(
            _reencrypt(old_key, new_key),
            CHECK_NAME,
            encrypt_with(new_key, CHECK_PLAINTEXT, aad=CHECK_AAD),
            utcnow(),
        )
        logger.warning("storage encryption key changed (%s)", counts)
        return counts

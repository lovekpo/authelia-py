"""Storage encryption key lifecycle: verify at startup, report, and rotate.

A known plaintext encrypted with the storage key is kept in ``encryption_checks``.
Starting with a different key fails fast instead of silently breaking every TOTP login
(or worse, writing new secrets under a second key).
"""

from __future__ import annotations

import logging

from app.domain.encryption.repositories.encryption_repository import (
    EncryptionRepository,
)
from app.domain.encryption.schemas.encryption import (
    EncryptedColumnReportSchema,
    EncryptionReportSchema,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.crypto import DecryptionError, decrypt_with, encrypt_with

logger = logging.getLogger(__name__)

CHECK_NAME = "storage_encryption_key"
CHECK_PLAINTEXT = b"authelia-py storage encryption check"
MIN_KEY_LENGTH = 20


class EncryptionKeyMismatchError(Exception):
    """The configured key cannot decrypt the stored data."""


class InvalidEncryptionKeyError(ValueError):
    """The requested new key is not acceptable."""


def _decrypts(key: str, value: bytes) -> bool:
    try:
        decrypt_with(key, value)
    except DecryptionError:
        return False
    return True


class EncryptionService:
    def __init__(self, repo: EncryptionRepository) -> None:
        self._repo = repo

    async def check(self, key: str) -> EncryptionReportSchema:
        stored = await self._repo.get_check(CHECK_NAME)
        matches = None
        if stored is not None:
            try:
                matches = decrypt_with(key, stored) == CHECK_PLAINTEXT
            except DecryptionError:
                matches = False
        columns = [
            EncryptedColumnReportSchema(
                column=column,
                total=len(values),
                invalid=sum(not _decrypts(key, v) for v in values),
            )
            for column, values in (await self._repo.encrypted_values()).items()
        ]
        return EncryptionReportSchema(key_matches_check=matches, columns=columns)

    async def ensure_key(self, key: str) -> None:
        """Startup guard. Records the check value on first use (after confirming the
        key decrypts whatever is already stored)."""
        stored = await self._repo.get_check(CHECK_NAME)
        if stored is not None:
            if not _decrypts(key, stored):
                raise EncryptionKeyMismatchError(
                    "STORAGE_ENCRYPTION_KEY does not match the key this database was "
                    "encrypted with. Restore the previous key, or rotate it with "
                    "`authelia-py storage encryption change-key`."
                )
            return
        report = await self.check(key)
        broken = [c for c in report.columns if c.invalid]
        if broken:
            details = ", ".join(f"{c.column}: {c.invalid}/{c.total}" for c in broken)
            raise EncryptionKeyMismatchError(
                f"STORAGE_ENCRYPTION_KEY cannot decrypt stored data ({details})."
            )
        await self._repo.save_check(
            CHECK_NAME, encrypt_with(key, CHECK_PLAINTEXT), utcnow()
        )
        logger.info("storage encryption check value recorded")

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
            lambda value: encrypt_with(new_key, decrypt_with(old_key, value)),
            CHECK_NAME,
            encrypt_with(new_key, CHECK_PLAINTEXT),
            utcnow(),
        )
        logger.warning("storage encryption key changed (%s)", counts)
        return counts

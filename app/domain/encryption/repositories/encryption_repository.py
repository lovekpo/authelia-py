"""Every encrypted column in the database, read and rewritten as one unit.

Re-encryption must cover all encrypted data in a single transaction, so this repository
reaches across features: ``ENCRYPTED_COLUMNS`` is the registry of encrypted columns
(add new ones here — ``tests/test_encryption.py`` checks it against the models).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.encryption.repositories.models.encryption_check import (
    EncryptionCheck,
)
from app.domain.totp.repositories.models.totp import TOTPConfiguration
from app.infrastructure.exceptions import StorageError

ENCRYPTED_COLUMNS = [(TOTPConfiguration, "secret")]


def column_name(model: type, attribute: str) -> str:
    return f"{model.__tablename__}.{attribute}"  # type: ignore[attr-defined]


class EncryptionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_check(self, name: str) -> bytes | None:
        try:
            row = await self._session.get(EncryptionCheck, name)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return row.value if row is not None else None

    async def save_check(self, name: str, value: bytes, now: datetime) -> None:
        try:
            await self._upsert_check(name, value, now)
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def encrypted_values(self) -> dict[str, list[bytes]]:
        """``{"table.column": [ciphertext, …]}`` for every encrypted column."""
        values: dict[str, list[bytes]] = {}
        try:
            for model, attribute in ENCRYPTED_COLUMNS:
                result = await self._session.execute(select(getattr(model, attribute)))
                values[column_name(model, attribute)] = [
                    v for v in result.scalars() if v is not None
                ]
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return values

    async def rewrite_all(
        self,
        transform: Callable[[bytes], bytes],
        check_name: str,
        check_value: bytes,
        now: datetime,
    ) -> dict[str, int]:
        """Apply ``transform`` to every encrypted value and replace the check value,
        all-or-nothing. An exception from ``transform`` rolls everything back."""
        counts: dict[str, int] = {}
        try:
            for model, attribute in ENCRYPTED_COLUMNS:
                rows = (await self._session.execute(select(model))).scalars().all()
                for row in rows:
                    value = getattr(row, attribute)
                    if value is not None:
                        setattr(row, attribute, transform(value))
                counts[column_name(model, attribute)] = len(rows)
            await self._upsert_check(check_name, check_value, now)
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        except BaseException:
            await self._session.rollback()
            raise
        return counts

    async def _upsert_check(self, name: str, value: bytes, now: datetime) -> None:
        row = await self._session.get(EncryptionCheck, name)
        if row is None:
            self._session.add(EncryptionCheck(name=name, value=value, updated_at=now))
        else:
            row.value = value
            row.updated_at = now

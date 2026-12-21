from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.totp.repositories.models.totp import TOTPConfiguration, TOTPHistory
from app.domain.totp.schemas.totp import TOTPConfigurationSchema
from app.infrastructure.crypto import column_aad
from app.infrastructure.exceptions import StorageError

SECRET_COLUMN = "totp_configurations.secret"


def secret_aad(username: str) -> bytes:
    """Associated data for a user's encrypted TOTP secret (bound to the username)."""
    return column_aad(SECRET_COLUMN, username)


class TOTPRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _commit(self) -> None:
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def get(self, username: str) -> TOTPConfigurationSchema | None:
        try:
            row = (
                await self._session.execute(
                    select(TOTPConfiguration).where(
                        TOTPConfiguration.username == username
                    )
                )
            ).scalar_one_or_none()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return TOTPConfigurationSchema.model_validate(row) if row is not None else None

    async def list_all(self) -> list[TOTPConfigurationSchema]:
        try:
            rows = (
                await self._session.execute(
                    select(TOTPConfiguration).order_by(TOTPConfiguration.username)
                )
            ).scalars()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return [TOTPConfigurationSchema.model_validate(r) for r in rows]

    async def save(self, config: TOTPConfigurationSchema) -> None:
        """Insert or replace the user's configuration."""
        try:
            await self._session.execute(
                delete(TOTPConfiguration).where(
                    TOTPConfiguration.username == config.username
                )
            )
            self._session.add(
                TOTPConfiguration(
                    username=config.username,
                    issuer=config.issuer,
                    algorithm=config.algorithm,
                    digits=config.digits,
                    period=config.period,
                    secret=config.secret,
                )
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()

    async def delete(self, username: str) -> bool:
        try:
            result = await self._session.execute(
                delete(TOTPConfiguration).where(TOTPConfiguration.username == username)
            )
            await self._session.execute(
                delete(TOTPHistory).where(TOTPHistory.username == username)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) > 0

    async def consume_step(self, username: str, step: int, now: datetime) -> bool:
        """Record ``step`` as used. False when it was already used (replay)."""
        self._session.add(TOTPHistory(username=username, step=step, created_at=now))
        try:
            await self._session.execute(
                update(TOTPConfiguration)
                .where(TOTPConfiguration.username == username)
                .values(last_used_at=now)
            )
            await self._session.commit()
        except IntegrityError:
            await self._session.rollback()
            return False
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return True

    async def purge_history_before(self, cutoff: datetime) -> int:
        try:
            result = await self._session.execute(
                delete(TOTPHistory).where(TOTPHistory.created_at < cutoff)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return result.rowcount or 0

from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.regulation.repositories.models.authentication_log import (
    AuthenticationLog,
)
from app.domain.regulation.schemas.regulation import AuthenticationAttemptSchema
from app.infrastructure.exceptions import StorageError


class AuthenticationLogRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(
        self, attempt: AuthenticationAttemptSchema, banned: bool = False
    ) -> None:
        self._session.add(AuthenticationLog(**attempt.model_dump(), banned=banned))
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def recent(
        self,
        since: datetime,
        limit: int,
        *,
        username: str | None = None,
        remote_ip: str | None = None,
        after: datetime | None = None,
    ) -> list[AuthenticationAttemptSchema]:
        """Newest-first attempts (excluding ban-time records) for a username or an IP.

        ``after`` is exclusive: DATETIME keeps whole seconds (MySQL rounds), so an
        attempt stored in the same second as ``after`` may predate it.
        """
        if (username is None) == (remote_ip is None):
            raise ValueError("pass exactly one of username / remote_ip")
        key = (
            AuthenticationLog.username == username
            if username is not None
            else AuthenticationLog.remote_ip == remote_ip
        )
        stmt = (
            select(AuthenticationLog)
            .where(
                key,
                AuthenticationLog.time >= since,
                AuthenticationLog.banned.is_(False),
                *([AuthenticationLog.time > after] if after is not None else []),
            )
            .order_by(AuthenticationLog.time.desc(), AuthenticationLog.id.desc())
            .limit(limit)
        )
        try:
            result = await self._session.execute(stmt)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return [AuthenticationAttemptSchema.model_validate(r) for r in result.scalars()]

    async def failing_subjects(self, since: datetime, *, by_ip: bool) -> list[str]:
        """Usernames (or client IPs) with a failed attempt since ``since``."""
        column = AuthenticationLog.remote_ip if by_ip else AuthenticationLog.username
        stmt = (
            select(column)
            .where(
                AuthenticationLog.time >= since,
                AuthenticationLog.successful.is_(False),
                AuthenticationLog.banned.is_(False),
                column.is_not(None),
            )
            .distinct()
            .order_by(column)
        )
        try:
            result = await self._session.execute(stmt)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return [value for value in result.scalars() if value]

    async def purge_before(self, cutoff: datetime) -> int:
        try:
            result = await self._session.execute(
                delete(AuthenticationLog).where(AuthenticationLog.time < cutoff)
            )
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return result.rowcount or 0

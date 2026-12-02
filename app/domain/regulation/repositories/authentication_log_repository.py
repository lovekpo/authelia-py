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
    ) -> list[AuthenticationAttemptSchema]:
        """Newest-first attempts (excluding ban-time records) for a username or an IP."""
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

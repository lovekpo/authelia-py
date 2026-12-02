from __future__ import annotations

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.preference.repositories.models.user_preference import UserPreference
from app.infrastructure.exceptions import StorageError


class PreferenceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_method(self, username: str) -> str | None:
        try:
            row = await self._session.get(UserPreference, username)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return row.second_factor_method if row is not None else None

    async def set_method(self, username: str, method: str) -> None:
        try:
            row = await self._session.get(UserPreference, username)
            if row is None:
                self._session.add(
                    UserPreference(username=username, second_factor_method=method)
                )
            else:
                row.second_factor_method = method
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

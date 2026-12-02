from __future__ import annotations

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.duo.repositories.models.duo_device import DuoDevice
from app.domain.duo.schemas.duo import DuoPreferenceSchema
from app.infrastructure.exceptions import StorageError


class DuoDeviceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, username: str) -> DuoPreferenceSchema | None:
        try:
            row = await self._session.get(DuoDevice, username)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return DuoPreferenceSchema.model_validate(row) if row is not None else None

    async def save(self, username: str, device: str, method: str) -> None:
        try:
            row = await self._session.get(DuoDevice, username)
            if row is None:
                self._session.add(
                    DuoDevice(username=username, device=device, method=method)
                )
            else:
                row.device = device
                row.method = method
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def delete(self, username: str) -> None:
        try:
            row = await self._session.get(DuoDevice, username)
            if row is not None:
                await self._session.delete(row)
                await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

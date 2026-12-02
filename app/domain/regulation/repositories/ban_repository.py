from __future__ import annotations

from datetime import datetime

from sqlalchemy import or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.regulation.repositories.models.ban import (
    RegulationBan,
    RegulationReset,
)
from app.domain.regulation.schemas.regulation import BanKind, ManualBanSchema
from app.infrastructure.exceptions import StorageError


class BanRepository:
    """Manual bans and automatic-ban resets (administrator actions)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _commit(self) -> None:
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def _scalars(self, stmt):  # type: ignore[no-untyped-def]
        try:
            return list((await self._session.execute(stmt)).scalars())
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    @staticmethod
    def _active(now: datetime):  # type: ignore[no-untyped-def]
        return (
            RegulationBan.revoked_at.is_(None),
            or_(RegulationBan.expires_at.is_(None), RegulationBan.expires_at > now),
        )

    async def active_manual_bans(
        self, now: datetime, subjects: list[tuple[BanKind, str]] | None = None
    ) -> list[ManualBanSchema]:
        """Active manual bans, for the given ``(kind, subject)`` pairs or all."""
        stmt = select(RegulationBan).where(*self._active(now))
        if subjects is not None:
            if not subjects:
                return []
            stmt = stmt.where(
                or_(
                    *(
                        (RegulationBan.kind == kind)
                        & (RegulationBan.subject == subject)
                        for kind, subject in subjects
                    )
                )
            )
        rows = await self._scalars(stmt.order_by(RegulationBan.id))
        return [ManualBanSchema.model_validate(r) for r in rows]

    async def add_manual_ban(
        self,
        kind: BanKind,
        subject: str,
        reason: str,
        now: datetime,
        expires_at: datetime | None,
    ) -> ManualBanSchema:
        row = RegulationBan(
            kind=kind,
            subject=subject,
            reason=reason,
            created_at=now,
            expires_at=expires_at,
        )
        self._session.add(row)
        await self._commit()
        return ManualBanSchema.model_validate(row)

    async def revoke_manual_bans(
        self, kind: BanKind, subject: str, now: datetime
    ) -> int:
        try:
            result = await self._session.execute(
                update(RegulationBan)
                .where(
                    RegulationBan.kind == kind,
                    RegulationBan.subject == subject,
                    *self._active(now),
                )
                .values(revoked_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return result.rowcount or 0

    async def reset_times(
        self, subjects: list[tuple[BanKind, str]]
    ) -> dict[tuple[str, str], datetime]:
        if not subjects:
            return {}
        rows = await self._scalars(
            select(RegulationReset).where(
                or_(
                    *(
                        (RegulationReset.kind == kind)
                        & (RegulationReset.subject == subject)
                        for kind, subject in subjects
                    )
                )
            )
        )
        return {(r.kind, r.subject): r.reset_at for r in rows}

    async def reset(self, kind: BanKind, subject: str, now: datetime) -> None:
        try:
            row = await self._session.get(RegulationReset, (kind, subject))
            if row is None:
                self._session.add(
                    RegulationReset(kind=kind, subject=subject, reset_at=now)
                )
            else:
                row.reset_at = now
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()

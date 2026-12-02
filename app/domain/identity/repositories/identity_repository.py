from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.identity.repositories.models.identity import (
    IdentityVerification,
    OneTimeCode,
)
from app.domain.identity.schemas.identity import (
    IdentityVerificationSchema,
    OneTimeCodeSchema,
)
from app.infrastructure.exceptions import StorageError


class IdentityRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _commit(self) -> None:
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def _scalar(self, stmt):  # type: ignore[no-untyped-def]
        try:
            return (await self._session.execute(stmt)).scalar_one_or_none()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    # ---- identity verification links -------------------------------------------------

    async def create_verification(
        self,
        *,
        public_id: str,
        token_digest: str,
        username: str,
        action: str,
        issued_at: datetime,
        expires_at: datetime,
        issued_ip: str | None,
    ) -> None:
        self._session.add(
            IdentityVerification(
                public_id=public_id,
                token_digest=token_digest,
                username=username,
                action=action,
                issued_at=issued_at,
                expires_at=expires_at,
                issued_ip=issued_ip,
            )
        )
        await self._commit()

    async def get_verification(
        self, token_digest: str
    ) -> IdentityVerificationSchema | None:
        row = await self._scalar(
            select(IdentityVerification).where(
                IdentityVerification.token_digest == token_digest
            )
        )
        return (
            IdentityVerificationSchema.model_validate(row) if row is not None else None
        )

    async def consume_verification(
        self, token_digest: str, now: datetime, consumed_ip: str | None
    ) -> bool:
        """Atomically mark a usable link consumed. False if already used/revoked/expired."""
        try:
            result = await self._session.execute(
                update(IdentityVerification)
                .where(
                    IdentityVerification.token_digest == token_digest,
                    IdentityVerification.consumed_at.is_(None),
                    IdentityVerification.revoked_at.is_(None),
                    IdentityVerification.expires_at > now,
                )
                .values(consumed_at=now, consumed_ip=consumed_ip)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    async def revoke_verification(self, token_digest: str, now: datetime) -> bool:
        try:
            result = await self._session.execute(
                update(IdentityVerification)
                .where(
                    IdentityVerification.token_digest == token_digest,
                    IdentityVerification.consumed_at.is_(None),
                    IdentityVerification.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    # ---- one-time codes ----------------------------------------------------------------

    async def create_code(
        self,
        *,
        public_id: str,
        code_digest: str,
        username: str,
        intent: str,
        issued_at: datetime,
        expires_at: datetime,
        issued_ip: str | None,
    ) -> None:
        # One outstanding code per user+intent: revoke older ones.
        try:
            await self._session.execute(
                update(OneTimeCode)
                .where(
                    OneTimeCode.username == username,
                    OneTimeCode.intent == intent,
                    OneTimeCode.consumed_at.is_(None),
                    OneTimeCode.revoked_at.is_(None),
                )
                .values(revoked_at=issued_at)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        self._session.add(
            OneTimeCode(
                public_id=public_id,
                code_digest=code_digest,
                username=username,
                intent=intent,
                issued_at=issued_at,
                expires_at=expires_at,
                issued_ip=issued_ip,
                attempts=0,
            )
        )
        await self._commit()

    async def latest_code(self, username: str, intent: str) -> OneTimeCodeSchema | None:
        row = await self._scalar(
            select(OneTimeCode)
            .where(
                OneTimeCode.username == username,
                OneTimeCode.intent == intent,
                OneTimeCode.consumed_at.is_(None),
                OneTimeCode.revoked_at.is_(None),
            )
            .order_by(OneTimeCode.issued_at.desc(), OneTimeCode.id.desc())
            .limit(1)
        )
        return OneTimeCodeSchema.model_validate(row) if row is not None else None

    async def register_code_attempt(
        self, public_id: str, max_attempts: int, now: datetime
    ) -> None:
        try:
            await self._session.execute(
                update(OneTimeCode)
                .where(OneTimeCode.public_id == public_id)
                .values(attempts=OneTimeCode.attempts + 1)
            )
            await self._session.execute(
                update(OneTimeCode)
                .where(
                    OneTimeCode.public_id == public_id,
                    OneTimeCode.attempts >= max_attempts,
                )
                .values(revoked_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()

    async def consume_code(self, public_id: str, now: datetime) -> bool:
        try:
            result = await self._session.execute(
                update(OneTimeCode)
                .where(
                    OneTimeCode.public_id == public_id,
                    OneTimeCode.consumed_at.is_(None),
                    OneTimeCode.revoked_at.is_(None),
                    OneTimeCode.expires_at > now,
                )
                .values(consumed_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    async def revoke_code(self, public_id: str, username: str, now: datetime) -> bool:
        try:
            result = await self._session.execute(
                update(OneTimeCode)
                .where(
                    OneTimeCode.public_id == public_id,
                    OneTimeCode.username == username,
                    OneTimeCode.consumed_at.is_(None),
                    OneTimeCode.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    async def revoke_code_by_public_id(self, public_id: str, now: datetime) -> bool:
        try:
            result = await self._session.execute(
                update(OneTimeCode)
                .where(
                    OneTimeCode.public_id == public_id,
                    OneTimeCode.consumed_at.is_(None),
                    OneTimeCode.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    async def purge_expired(self, cutoff: datetime) -> int:
        try:
            a = await self._session.execute(
                delete(IdentityVerification).where(
                    IdentityVerification.expires_at < cutoff
                )
            )
            b = await self._session.execute(
                delete(OneTimeCode).where(
                    or_(
                        OneTimeCode.expires_at < cutoff, OneTimeCode.revoked_at < cutoff
                    )
                )
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (a.rowcount or 0) + (b.rowcount or 0)

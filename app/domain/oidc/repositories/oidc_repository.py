from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.oidc.repositories.models.oidc import (
    OAuth2ConsentPreconfiguration,
    OAuth2ConsentSession,
    OAuth2Token,
    UserOpaqueIdentifier,
)
from app.domain.oidc.schemas.oidc import (
    ConsentPreconfigurationSchema,
    ConsentSessionSchema,
    TokenRecordSchema,
)
from app.infrastructure.exceptions import StorageError


class OIDCRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # ---- helpers ---------------------------------------------------------------------

    async def _commit(self) -> None:
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def _execute(self, stmt: Any) -> Any:
        try:
            return await self._session.execute(stmt)
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def _write(self, stmt: Any) -> int:
        result = await self._execute(stmt)
        await self._commit()
        return result.rowcount or 0

    # ---- tokens ----------------------------------------------------------------------

    async def create_token(self, record: TokenRecordSchema) -> None:
        self._session.add(OAuth2Token(**record.model_dump()))
        await self._commit()

    async def create_token_once(self, record: TokenRecordSchema) -> bool:
        """Insert unless the signature exists (False) — e.g. a replayed assertion jti."""
        self._session.add(OAuth2Token(**record.model_dump()))
        try:
            await self._session.commit()
        except IntegrityError:
            await self._session.rollback()
            return False
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return True

    async def get_token(self, signature: str) -> TokenRecordSchema | None:
        result = await self._execute(
            select(OAuth2Token).where(OAuth2Token.signature == signature)
        )
        row = result.scalar_one_or_none()
        return TokenRecordSchema.model_validate(row) if row is not None else None

    async def mark_used(self, signature: str, now: datetime) -> bool:
        """Atomically consume a token. False when it was already used/revoked."""
        count = await self._write(
            update(OAuth2Token)
            .where(
                OAuth2Token.signature == signature,
                OAuth2Token.used_at.is_(None),
                OAuth2Token.revoked_at.is_(None),
            )
            .values(used_at=now)
        )
        return count == 1

    async def revoke_token(self, signature: str, now: datetime) -> bool:
        count = await self._write(
            update(OAuth2Token)
            .where(OAuth2Token.signature == signature, OAuth2Token.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        return count == 1

    async def revoke_grant(self, grant_id: str, now: datetime) -> int:
        return await self._write(
            update(OAuth2Token)
            .where(OAuth2Token.grant_id == grant_id, OAuth2Token.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    # ---- consent sessions ------------------------------------------------------------

    async def create_consent(self, consent: ConsentSessionSchema) -> None:
        self._session.add(OAuth2ConsentSession(**consent.model_dump()))
        await self._commit()

    async def get_consent(self, challenge_id: str) -> ConsentSessionSchema | None:
        result = await self._execute(
            select(OAuth2ConsentSession).where(
                OAuth2ConsentSession.challenge_id == challenge_id
            )
        )
        row = result.scalar_one_or_none()
        return ConsentSessionSchema.model_validate(row) if row is not None else None

    async def respond_consent(
        self,
        challenge_id: str,
        *,
        granted: bool,
        scopes: list[str],
        audience: list[str],
        now: datetime,
    ) -> bool:
        count = await self._write(
            update(OAuth2ConsentSession)
            .where(
                OAuth2ConsentSession.challenge_id == challenge_id,
                OAuth2ConsentSession.responded_at.is_(None),
            )
            .values(
                responded_at=now,
                granted=granted,
                granted_scopes=scopes,
                granted_audience=audience,
            )
        )
        return count == 1

    async def use_consent(self, challenge_id: str, now: datetime) -> bool:
        count = await self._write(
            update(OAuth2ConsentSession)
            .where(
                OAuth2ConsentSession.challenge_id == challenge_id,
                OAuth2ConsentSession.used_at.is_(None),
                OAuth2ConsentSession.granted.is_(True),
            )
            .values(used_at=now)
        )
        return count == 1

    # ---- pre-configured consent ------------------------------------------------------

    async def create_preconfiguration(self, pre: ConsentPreconfigurationSchema) -> None:
        self._session.add(OAuth2ConsentPreconfiguration(**pre.model_dump()))
        await self._commit()

    async def active_preconfigurations(
        self, username: str, client_id: str, now: datetime
    ) -> list[ConsentPreconfigurationSchema]:
        result = await self._execute(
            select(OAuth2ConsentPreconfiguration).where(
                OAuth2ConsentPreconfiguration.username == username,
                OAuth2ConsentPreconfiguration.client_id == client_id,
                OAuth2ConsentPreconfiguration.revoked.is_(False),
                OAuth2ConsentPreconfiguration.expires_at > now,
            )
        )
        return [
            ConsentPreconfigurationSchema.model_validate(r) for r in result.scalars()
        ]

    # ---- subject identifiers ---------------------------------------------------------

    async def get_or_create_subject(self, username: str, sector: str = "") -> str:
        stmt = select(UserOpaqueIdentifier.identifier).where(
            UserOpaqueIdentifier.sector == sector,
            UserOpaqueIdentifier.username == username,
        )
        existing = (await self._execute(stmt)).scalar_one_or_none()
        if existing is not None:
            return existing
        identifier = str(uuid.uuid4())
        self._session.add(
            UserOpaqueIdentifier(
                sector=sector, username=username, identifier=identifier
            )
        )
        try:
            await self._session.commit()
        except IntegrityError:
            # Concurrent creation: the other writer won; read its value.
            await self._session.rollback()
            existing = (await self._execute(stmt)).scalar_one_or_none()
            if existing is None:
                raise StorageError("unable to allocate subject identifier") from None
            return existing
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return identifier

    async def username_for_subject(self, subject: str) -> str | None:
        result = await self._execute(
            select(UserOpaqueIdentifier.username).where(
                UserOpaqueIdentifier.identifier == subject
            )
        )
        return result.scalar_one_or_none()

    # ---- maintenance -----------------------------------------------------------------

    async def purge_expired(self, cutoff: datetime) -> int:
        """Delete tokens, consent sessions and preconfigurations expired before cutoff."""
        total = 0
        for stmt in (
            delete(OAuth2Token).where(OAuth2Token.expires_at < cutoff),
            delete(OAuth2ConsentSession).where(
                OAuth2ConsentSession.expires_at < cutoff
            ),
            delete(OAuth2ConsentPreconfiguration).where(
                OAuth2ConsentPreconfiguration.expires_at < cutoff
            ),
        ):
            total += (await self._execute(stmt)).rowcount or 0
        await self._commit()
        return total

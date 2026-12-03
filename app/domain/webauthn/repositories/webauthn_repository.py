from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.webauthn.repositories.models.webauthn import (
    WebAuthnCredential,
    WebAuthnUser,
)
from app.domain.webauthn.schemas.webauthn import (
    NewWebAuthnCredentialSchema,
    WebAuthnCredentialSchema,
)
from app.infrastructure.exceptions import ConflictError, StorageError
from app.infrastructure.i18n import N_


class DuplicateCredentialError(ConflictError):
    default_message = N_("A credential with this description or id already exists.")


class WebAuthnRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _commit(self) -> None:
        try:
            await self._session.commit()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def _all(self, stmt):  # type: ignore[no-untyped-def]
        try:
            return (await self._session.execute(stmt)).scalars().all()
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def list_all(self) -> list[WebAuthnCredentialSchema]:
        rows = await self._all(
            select(WebAuthnCredential).order_by(
                WebAuthnCredential.username, WebAuthnCredential.id
            )
        )
        return [WebAuthnCredentialSchema.model_validate(r) for r in rows]

    async def list_for_user(
        self, username: str, rp_id: str | None = None
    ) -> list[WebAuthnCredentialSchema]:
        stmt = select(WebAuthnCredential).where(WebAuthnCredential.username == username)
        if rp_id is not None:
            stmt = stmt.where(WebAuthnCredential.rp_id == rp_id)
        rows = await self._all(stmt.order_by(WebAuthnCredential.id))
        return [WebAuthnCredentialSchema.model_validate(r) for r in rows]

    async def get_by_credential_id(
        self, credential_id: str
    ) -> WebAuthnCredentialSchema | None:
        rows = await self._all(
            select(WebAuthnCredential).where(
                WebAuthnCredential.credential_id == credential_id
            )
        )
        return WebAuthnCredentialSchema.model_validate(rows[0]) if rows else None

    async def create(self, credential: NewWebAuthnCredentialSchema) -> None:
        data = credential.model_dump()
        data["transports"] = ",".join(credential.transports)
        self._session.add(WebAuthnCredential(**data))
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise DuplicateCredentialError from exc
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc

    async def record_use(
        self,
        credential_id: str,
        sign_count: int,
        backup_state: bool,
        now: datetime,
    ) -> None:
        try:
            await self._session.execute(
                update(WebAuthnCredential)
                .where(WebAuthnCredential.credential_id == credential_id)
                .values(
                    sign_count=sign_count, backup_state=backup_state, last_used_at=now
                )
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()

    async def rename(self, username: str, id_: int, description: str) -> bool:
        try:
            result = await self._session.execute(
                update(WebAuthnCredential)
                .where(
                    WebAuthnCredential.id == id_,
                    WebAuthnCredential.username == username,
                )
                .values(description=description)
            )
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise DuplicateCredentialError from exc
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return (result.rowcount or 0) == 1

    async def delete(self, username: str, id_: int) -> bool:
        try:
            result = await self._session.execute(
                delete(WebAuthnCredential).where(
                    WebAuthnCredential.id == id_,
                    WebAuthnCredential.username == username,
                )
            )
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        await self._commit()
        return (result.rowcount or 0) == 1

    # ---- user handles --------------------------------------------------------------

    async def get_user_handle(self, rp_id: str, username: str) -> str | None:
        rows = await self._all(
            select(WebAuthnUser).where(
                WebAuthnUser.rp_id == rp_id, WebAuthnUser.username == username
            )
        )
        return rows[0].user_handle if rows else None

    async def create_user_handle(self, rp_id: str, username: str, handle: str) -> str:
        """Store ``handle`` unless one exists already; return the effective handle."""
        self._session.add(
            WebAuthnUser(rp_id=rp_id, username=username, user_handle=handle)
        )
        try:
            await self._session.commit()
        except IntegrityError:
            await self._session.rollback()
            existing = await self.get_user_handle(rp_id, username)
            if existing is None:  # pragma: no cover - concurrent delete
                raise StorageError("webauthn user handle race") from None
            return existing
        except SQLAlchemyError as exc:
            await self._session.rollback()
            raise StorageError(str(exc)) from exc
        return handle

    async def username_for_handle(self, rp_id: str, handle: str) -> str | None:
        rows = await self._all(
            select(WebAuthnUser).where(
                WebAuthnUser.rp_id == rp_id, WebAuthnUser.user_handle == handle
            )
        )
        return rows[0].username if rows else None

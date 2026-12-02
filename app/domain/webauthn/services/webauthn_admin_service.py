"""Administrator operations on WebAuthn credentials (``storage user webauthn``)."""

from __future__ import annotations

import logging

from app.domain.webauthn.repositories.webauthn_repository import WebAuthnRepository
from app.domain.webauthn.schemas.webauthn import WebAuthnCredentialSchema

logger = logging.getLogger(__name__)


class WebAuthnAdminService:
    def __init__(self, repo: WebAuthnRepository) -> None:
        self._repo = repo

    async def list(self, username: str | None = None) -> list[WebAuthnCredentialSchema]:
        if username is None:
            return await self._repo.list_all()
        return await self._repo.list_for_user(username)

    async def delete(
        self,
        username: str,
        *,
        id_: int | None = None,
        description: str | None = None,
    ) -> list[WebAuthnCredentialSchema]:
        """Delete one credential (by id or description) or, with neither, all of them.

        Returns the deleted credentials.
        """
        targets = [
            c
            for c in await self._repo.list_for_user(username)
            if (id_ is None or c.id == id_)
            and (description is None or c.description == description)
        ]
        for credential in targets:
            await self._repo.delete(username, credential.id)
            logger.warning(
                "WebAuthn credential %s (%s) of %s deleted by an administrator",
                credential.id,
                credential.description,
                username,
            )
        return targets

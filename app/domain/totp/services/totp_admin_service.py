"""Administrator operations on TOTP configurations (``storage user totp``)."""

from __future__ import annotations

import logging

from app.domain.totp.repositories.totp_repository import TOTPRepository, secret_aad
from app.domain.totp.schemas.totp import TOTPConfigurationSchema, TOTPExportSchema
from app.domain.totp.services.totp_service import build_otp
from app.infrastructure.crypto import DecryptionError, decrypt

logger = logging.getLogger(__name__)


class TOTPExportError(RuntimeError):
    """Some secrets cannot be decrypted with the current key."""


class TOTPAdminService:
    def __init__(self, repo: TOTPRepository) -> None:
        self._repo = repo

    async def list(self) -> list[TOTPConfigurationSchema]:
        return await self._repo.list_all()

    async def delete(self, username: str) -> bool:
        deleted = await self._repo.delete(username)
        if deleted:
            logger.warning(
                "TOTP configuration of %s deleted by an administrator", username
            )
        return deleted

    async def export(self) -> list[TOTPExportSchema]:
        exported: list[TOTPExportSchema] = []
        failed: list[str] = []
        for config in await self._repo.list_all():
            try:
                secret = decrypt(
                    config.secret, aad=secret_aad(config.username)
                ).decode()
            except DecryptionError:
                failed.append(config.username)
                continue
            otp = build_otp(secret, config.algorithm, config.digits, config.period)
            exported.append(
                TOTPExportSchema(
                    username=config.username,
                    issuer=config.issuer,
                    algorithm=config.algorithm,
                    digits=config.digits,
                    period=config.period,
                    secret=secret,
                    uri=otp.provisioning_uri(
                        name=config.username, issuer_name=config.issuer
                    ),
                    created_at=config.created_at,
                    last_used_at=config.last_used_at,
                )
            )
        if failed:
            raise TOTPExportError(
                "cannot decrypt the TOTP secret of: " + ", ".join(failed)
            )
        return exported

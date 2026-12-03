"""Duo push second factor (preauth → device selection → auth)."""

from __future__ import annotations

import logging

from app.domain.duo.repositories.duo_client import SUPPORTED_METHODS, DuoAPIClient
from app.domain.duo.repositories.duo_device_repository import DuoDeviceRepository
from app.domain.duo.schemas.duo import (
    DuoDeviceSchema,
    DuoDevicesSchema,
    DuoPreAuthSchema,
    DuoSignResultSchema,
)
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.regulation.services.regulation_service import RegulationService
from app.domain.session.schemas.session import UserSessionSchema
from app.infrastructure.config import DuoConfig
from app.infrastructure.exceptions import AuthenticationFailedError, ValidationError
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)


class InvalidDuoDeviceError(ValidationError):
    default_message = N_("Unknown Duo device or unsupported method.")


class DuoService:
    def __init__(
        self,
        client: DuoAPIClient,
        repo: DuoDeviceRepository,
        regulation: RegulationService,
        config: DuoConfig,
    ) -> None:
        self._client = client
        self._repo = repo
        self._regulation = regulation
        self._config = config

    def _enroll_url(self, preauth: DuoPreAuthSchema) -> str | None:
        return preauth.enroll_url if self._config.enable_self_enrollment else None

    async def has_device(self, username: str) -> bool:
        return await self._repo.get(username) is not None

    async def devices(self, username: str, ipaddr: str | None) -> DuoDevicesSchema:
        preauth = await self._client.preauth(username, ipaddr)
        if preauth.result == "enroll":
            return DuoDevicesSchema(
                result="enroll", enroll_url=self._enroll_url(preauth)
            )
        return DuoDevicesSchema(result=preauth.result, devices=preauth.devices)

    async def select_device(
        self, username: str, device: str, method: str, ipaddr: str | None
    ) -> None:
        if method not in SUPPORTED_METHODS:
            raise InvalidDuoDeviceError
        preauth = await self._client.preauth(username, ipaddr)
        if not any(
            d.device == device and method in d.capabilities for d in preauth.devices
        ):
            raise InvalidDuoDeviceError
        await self._repo.save(username, device, method)

    async def _pick(
        self, username: str, devices: list[DuoDeviceSchema]
    ) -> tuple[str, str] | None:
        stored = await self._repo.get(username)
        if stored is not None and any(
            d.device == stored.device and stored.method in d.capabilities
            for d in devices
        ):
            return stored.device, stored.method
        push = [d for d in devices if "push" in d.capabilities]
        if len(devices) == 1 and push:
            await self._repo.save(username, push[0].device, "push")
            return push[0].device, "push"
        return None

    async def sign(
        self, session: UserSessionSchema, context: RequestContextSchema
    ) -> DuoSignResultSchema:
        """Run a Duo authentication. ``allow`` means the second factor succeeded.

        ``enroll``/``select`` ask the portal for user action. Raises
        ``AuthenticationFailedError`` when Duo denies.
        """
        username = session.username
        await self._regulation.ensure_not_banned(username, context)
        preauth = await self._client.preauth(username, context.remote_ip)
        match preauth.result:
            case "allow":
                await self._regulation.record(username, True, "duo", context)
                return DuoSignResultSchema(result="allow")
            case "enroll":
                return DuoSignResultSchema(
                    result="enroll", enroll_url=self._enroll_url(preauth)
                )
            case "auth":
                pass
            case _:
                await self._regulation.record(username, False, "duo", context)
                raise AuthenticationFailedError(f"duo_preauth_{preauth.result}")
        picked = await self._pick(username, preauth.devices)
        if picked is None:
            return DuoSignResultSchema(result="select", devices=preauth.devices)
        device, method = picked
        result = await self._client.auth(
            username, device, method, context.remote_ip, pushinfo=None
        )
        ok = result == "allow"
        await self._regulation.record(username, ok, "duo", context)
        if not ok:
            raise AuthenticationFailedError("duo_denied")
        return DuoSignResultSchema(result="allow")

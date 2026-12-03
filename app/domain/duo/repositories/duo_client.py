"""Duo Auth API client (duo_client is synchronous → worker threads)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import duo_client

from app.domain.duo.schemas.duo import DuoDeviceSchema, DuoPreAuthSchema
from app.infrastructure.config import DuoConfig
from app.infrastructure.exceptions import ExternalServiceError
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)

# Methods that complete out of band (no passcode round-trip).
SUPPORTED_METHODS = ("push", "phone")


class DuoUnavailableError(ExternalServiceError):
    default_message = N_("Duo is unavailable.")


class DuoAPIClient:
    def __init__(self, config: DuoConfig) -> None:
        self._config = config

    def _auth(self) -> duo_client.Auth:
        return duo_client.Auth(
            ikey=self._config.integration_key,
            skey=self._config.secret_key.get_secret_value(),
            host=self._config.hostname,
            timeout=30,
        )

    async def _call(self, method: str, **kwargs: Any) -> dict[str, Any]:
        def _run() -> dict[str, Any]:
            return getattr(self._auth(), method)(**kwargs)

        try:
            return await asyncio.to_thread(_run)
        except Exception as exc:  # duo_client raises RuntimeError / socket errors
            logger.error("duo %s failed: %s", method, exc)
            raise DuoUnavailableError from exc

    async def preauth(self, username: str, ipaddr: str | None) -> DuoPreAuthSchema:
        response = await self._call("preauth", username=username, ipaddr=ipaddr)
        devices = [
            DuoDeviceSchema(
                device=d.get("device", ""),
                display_name=d.get("display_name") or d.get("name") or "",
                capabilities=[
                    c for c in d.get("capabilities", []) if c in SUPPORTED_METHODS
                ],
            )
            for d in response.get("devices", [])
        ]
        return DuoPreAuthSchema(
            result=response.get("result", "deny"),
            devices=[d for d in devices if d.capabilities],
            enroll_url=response.get("enroll_portal_url"),
            status_msg=response.get("status_msg", ""),
        )

    async def auth(
        self,
        username: str,
        device: str,
        method: str,
        ipaddr: str | None,
        pushinfo: str | None = None,
    ) -> str:
        """Blocks until the user answers the push / call. Returns allow | deny."""
        response = await self._call(
            "auth",
            factor=method,
            username=username,
            device=device,
            ipaddr=ipaddr,
            pushinfo=pushinfo,
        )
        return str(response.get("result", "deny"))

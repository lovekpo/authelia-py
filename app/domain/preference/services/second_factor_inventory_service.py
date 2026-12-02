"""Aggregates per-method configuration state for the portal (lives with TOTP as the
first second-factor feature; it only reads the other features' repositories)."""

from __future__ import annotations

from app.domain.duo.repositories.duo_device_repository import DuoDeviceRepository
from app.domain.preference.services.preference_service import PreferenceService
from app.domain.totp.repositories.totp_repository import TOTPRepository
from app.domain.totp.schemas.totp import SecondFactorInventorySchema
from app.domain.webauthn.repositories.webauthn_repository import WebAuthnRepository


class SecondFactorInventoryService:
    def __init__(
        self,
        totp: TOTPRepository,
        webauthn: WebAuthnRepository,
        duo: DuoDeviceRepository,
        preferences: PreferenceService,
        duo_enabled: bool,
    ) -> None:
        self._totp = totp
        self._webauthn = webauthn
        self._duo = duo
        self._preferences = preferences
        self._duo_enabled = duo_enabled

    async def inventory(self, username: str) -> SecondFactorInventorySchema:
        has_totp = await self._totp.get(username) is not None
        has_webauthn = bool(await self._webauthn.list_for_user(username))
        # With Duo, the device lives at Duo; a stored selection means it was used.
        has_duo = self._duo_enabled and await self._duo.get(username) is not None
        draft = SecondFactorInventorySchema(
            method="", has_totp=has_totp, has_webauthn=has_webauthn, has_duo=has_duo
        )
        method = await self._preferences.get_method(username, draft.configured)
        return draft.model_copy(update={"method": method})

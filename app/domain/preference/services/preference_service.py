from __future__ import annotations

from app.domain.preference.repositories.preference_repository import (
    PreferenceRepository,
)
from app.infrastructure.exceptions import ValidationError
from app.infrastructure.i18n import N_


class UnknownMethodError(ValidationError):
    default_message = N_("Unknown or disabled second factor method.")


class PreferenceService:
    """The user's preferred second factor method."""

    def __init__(
        self,
        repo: PreferenceRepository,
        available_methods: list[str],
        default_method: str = "",
    ) -> None:
        self._repo = repo
        self._available = available_methods
        self._default = default_method

    @property
    def available_methods(self) -> list[str]:
        return list(self._available)

    async def get_method(
        self, username: str, configured: list[str] | None = None
    ) -> str:
        """Stored preference → configured default → a method the user has set up → first."""
        stored = await self._repo.get_method(username)
        if stored in self._available:
            return stored
        if self._default in self._available:
            return self._default
        for method in configured or []:
            if method in self._available:
                return method
        return self._available[0] if self._available else ""

    async def set_method(self, username: str, method: str) -> None:
        if method not in self._available:
            raise UnknownMethodError
        await self._repo.set_method(username, method)

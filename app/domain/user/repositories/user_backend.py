from __future__ import annotations

from typing import Protocol

from app.domain.user.schemas.user import UserDetailsSchema


class UserBackendError(Exception):
    """The backend itself failed (file unreadable, LDAP down) — not a bad password."""


class UserBackend(Protocol):
    """Contract shared by the file and LDAP user repositories."""

    async def check_password(self, username: str, password: str) -> bool:
        """True when the credentials are valid and the account is enabled."""
        ...

    async def get_details(self, username: str) -> UserDetailsSchema | None:
        """Details for ``username`` (or an email, when the backend allows it)."""
        ...

    async def update_password(self, username: str, new_password: str) -> None: ...

    async def ping(self) -> None:
        """Raise ``UserBackendError`` when the backend is unusable (health/startup)."""
        ...

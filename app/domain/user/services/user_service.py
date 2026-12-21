from __future__ import annotations

import logging

from app.domain.user.repositories.user_backend import UserBackend, UserBackendError
from app.domain.user.schemas.user import PasswordPolicySchema, UserDetailsSchema
from app.domain.user.services.password_hashing import PasswordTooLongError
from app.domain.user.services.password_policy import (
    PasswordPolicyError,
    PasswordPolicyService,
)
from app.infrastructure.exceptions import (
    AuthenticationFailedError,
    ServiceUnavailableError,
    ValidationError,
)
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)


class SamePasswordError(ValidationError):
    default_message = N_("You cannot reuse your current password.")


class UserService:
    """Credential checks and password management on top of the configured backend."""

    def __init__(self, backend: UserBackend, policy: PasswordPolicyService) -> None:
        self._backend = backend
        self._policy = policy

    async def check_password(self, username: str, password: str) -> bool:
        try:
            return await self._backend.check_password(username, password)
        except UserBackendError as exc:
            logger.error("authentication backend failure: %s", exc)
            raise ServiceUnavailableError(
                "Authentication backend unavailable."
            ) from exc

    async def authenticate(self, username: str, password: str) -> UserDetailsSchema:
        """Return the user's details when the credentials are valid.

        Raises ``AuthenticationFailedError`` (generic) for unknown users, wrong passwords
        and disabled accounts alike.
        """
        if not await self.check_password(username, password):
            raise AuthenticationFailedError("invalid_credentials")
        details = await self.get_details(username)
        if details is None:
            raise AuthenticationFailedError("user_vanished")
        return details

    async def get_details(self, username: str) -> UserDetailsSchema | None:
        try:
            return await self._backend.get_details(username)
        except UserBackendError as exc:
            logger.error("authentication backend failure: %s", exc)
            raise ServiceUnavailableError(
                "Authentication backend unavailable."
            ) from exc

    def password_policy(self) -> PasswordPolicySchema:
        return self._policy.describe()

    async def change_password(
        self, username: str, old_password: str, new_password: str
    ) -> None:
        if not await self.check_password(username, old_password):
            raise AuthenticationFailedError("change_password_wrong_old")
        if old_password == new_password:
            raise SamePasswordError
        await self.reset_password(username, new_password)

    async def validate_new_password(self, username: str, new_password: str) -> None:
        """Raise ``PasswordPolicyError`` when ``new_password`` violates the policy."""
        details = await self.get_details(username)
        user_inputs = [username] + (
            [details.display_name, *details.emails] if details else []
        )
        self._policy.validate(new_password, user_inputs)

    async def reset_password(self, username: str, new_password: str) -> None:
        await self.validate_new_password(username, new_password)
        try:
            await self._backend.update_password(username, new_password)
        except PasswordTooLongError as exc:
            raise PasswordPolicyError(N_("Password is too long.")) from exc
        except UserBackendError as exc:
            logger.error("password update failed for %s: %s", username, exc)
            raise ServiceUnavailableError(N_("Unable to update the password.")) from exc

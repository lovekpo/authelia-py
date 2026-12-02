"""Password reset via an emailed one-time link."""

from __future__ import annotations

import logging
import uuid
from urllib.parse import quote

from app.domain.identity.repositories.identity_repository import IdentityRepository
from app.domain.notification.services.notification_service import NotificationService
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.user.services.user_service import UserService
from app.infrastructure.clock import utcnow
from app.infrastructure.config import ResetPasswordValidationConfig
from app.infrastructure.crypto import random_token, token_digest
from app.infrastructure.exceptions import ForbiddenError

logger = logging.getLogger(__name__)

ACTION_RESET_PASSWORD = "reset_password"


class InvalidResetTokenError(ForbiddenError):
    default_message = "The link is invalid, expired or has already been used."


class PasswordResetService:
    def __init__(
        self,
        repo: IdentityRepository,
        users: UserService,
        notifications: NotificationService,
        config: ResetPasswordValidationConfig,
    ) -> None:
        self._repo = repo
        self._users = users
        self._notifications = notifications
        self._config = config

    async def start(
        self, username: str, portal_url: str, context: RequestContextSchema
    ) -> None:
        """Email a reset link. Silent for unknown users (no account enumeration)."""
        details = await self._users.get_details(username)
        if details is None or not details.email:
            logger.info(
                "password reset requested for unknown/emailless user %r", username
            )
            return
        token = random_token(32)
        now = utcnow()
        await self._repo.create_verification(
            public_id=str(uuid.uuid4()),
            token_digest=token_digest(token),
            username=details.username,
            action=ACTION_RESET_PASSWORD,
            issued_at=now,
            expires_at=now + self._config.token_lifespan,
            issued_ip=context.remote_ip,
        )
        encoded = quote(token, safe="")
        await self._notifications.send_password_reset_link(
            details,
            link=f"{portal_url}/reset-password/finish?token={encoded}",
            revoke_link=f"{portal_url}/reset-password/revoke?token={encoded}",
            lifespan=self._config.token_lifespan,
            remote_ip=context.remote_ip,
        )

    async def validate(self, token: str) -> str:
        """The username the link was issued for. Raises ``InvalidResetTokenError``."""
        record = await self._repo.get_verification(token_digest(token))
        if (
            record is None
            or record.action != ACTION_RESET_PASSWORD
            or not record.usable(utcnow())
        ):
            raise InvalidResetTokenError
        return record.username

    async def complete(
        self, token: str, new_password: str, context: RequestContextSchema
    ) -> str:
        username = await self.validate(token)
        # Policy first so a weak password does not burn the link.
        await self._users.validate_new_password(username, new_password)
        if not await self._repo.consume_verification(
            token_digest(token), utcnow(), context.remote_ip
        ):
            raise InvalidResetTokenError
        await self._users.reset_password(username, new_password)
        details = await self._users.get_details(username)
        if details is not None:
            await self._notifications.send_event(
                details, "Password Reset", {"IP": context.remote_ip or "unknown"}
            )
        return username

    async def revoke(self, token: str) -> bool:
        return await self._repo.revoke_verification(token_digest(token), utcnow())

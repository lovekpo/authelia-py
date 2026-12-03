"""Password reset via an emailed one-time link."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
import uuid
from collections.abc import Coroutine
from typing import Any
from urllib.parse import quote

from app.domain.identity.repositories.identity_repository import IdentityRepository
from app.domain.notification.services.notification_service import (
    DETAIL_IP,
    EVENT_PASSWORD_RESET,
    NotificationService,
)
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.user.services.user_service import UserService
from app.infrastructure.clock import utcnow
from app.infrastructure.config import ResetPasswordValidationConfig
from app.infrastructure.crypto import random_token, token_digest
from app.infrastructure.exceptions import ForbiddenError
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)

ACTION_RESET_PASSWORD = "reset_password"

# start() answers the same way for every username, and must take as long too: the
# email goes out in the background (an SMTP round trip only for real users would tell
# them apart), and every call is padded to a minimum duration for the rest.
BACKGROUND_DELIVERY = True
_MIN_START_SECONDS = 0.25
_JITTER_SECONDS = 0.1
_deliveries: set[asyncio.Task[None]] = set()


async def _pad(started: float) -> None:
    target = _MIN_START_SECONDS + secrets.randbelow(1000) / 1000 * _JITTER_SECONDS
    remaining = target - (time.monotonic() - started)
    if remaining > 0:
        await asyncio.sleep(remaining)


async def _deliver(send: Coroutine[Any, Any, None]) -> None:
    if not BACKGROUND_DELIVERY:
        await send
        return

    async def run() -> None:
        try:
            await send
        except Exception:
            logger.exception("password reset email could not be sent")

    task = asyncio.create_task(run())
    _deliveries.add(task)  # keep a reference until it is done
    task.add_done_callback(_deliveries.discard)


class InvalidResetTokenError(ForbiddenError):
    default_message = N_("The link is invalid, expired or has already been used.")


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
        started = time.monotonic()
        try:
            await self._start(username, portal_url, context)
        finally:
            await _pad(started)

    async def _start(
        self, username: str, portal_url: str, context: RequestContextSchema
    ) -> None:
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
        await _deliver(
            self._notifications.send_password_reset_link(
                details,
                link=f"{portal_url}/reset-password/finish?token={encoded}",
                revoke_link=f"{portal_url}/reset-password/revoke?token={encoded}",
                lifespan=self._config.token_lifespan,
                remote_ip=context.remote_ip,
            )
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
                details,
                EVENT_PASSWORD_RESET,
                {DETAIL_IP: context.remote_ip or "unknown"},
            )
        return username

    async def revoke(self, token: str) -> bool:
        return await self._repo.revoke_verification(token_digest(token), utcnow())

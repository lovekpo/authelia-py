from __future__ import annotations

import asyncio
import logging
import secrets
import time

from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.regulation.services.regulation_service import RegulationService
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.session_service import SessionService
from app.domain.user.schemas.user import UserDetailsSchema
from app.domain.user.services.user_service import UserService
from app.infrastructure.exceptions import AuthenticationFailedError

logger = logging.getLogger(__name__)

# Failed attempts are padded to a minimum duration (+ jitter) so response timing does
# not reveal whether the username exists or which check failed.
_MIN_FAILURE_SECONDS = 0.35
_JITTER_SECONDS = 0.15


async def _pad_failure(started: float) -> None:
    target = _MIN_FAILURE_SECONDS + secrets.randbelow(1000) / 1000 * _JITTER_SECONDS
    remaining = target - (time.monotonic() - started)
    if remaining > 0:
        await asyncio.sleep(remaining)


class CredentialService:
    """Regulated username/password verification (portal login and HTTP Basic)."""

    def __init__(self, users: UserService, regulation: RegulationService) -> None:
        self._users = users
        self._regulation = regulation

    async def verify(
        self,
        username: str,
        password: str,
        context: RequestContextSchema,
        auth_type: str = "password",
    ) -> UserDetailsSchema:
        """Raises ``AuthenticationFailedError`` (generic) on any failure."""
        started = time.monotonic()
        try:
            await self._regulation.ensure_not_banned(username, context)
            ok = await self._users.check_password(username, password)
            await self._regulation.record(username, ok, auth_type, context)
            if not ok:
                raise AuthenticationFailedError("invalid_credentials")
            details = await self._users.get_details(username)
            if details is None:
                raise AuthenticationFailedError("user_vanished")
            return details
        except AuthenticationFailedError as exc:
            logger.info("1FA failed for %r: %s", username, exc.reason)
            await _pad_failure(started)
            raise


class FirstFactorService:
    def __init__(
        self, credentials: CredentialService, sessions: SessionService
    ) -> None:
        self._credentials = credentials
        self._sessions = sessions

    async def login(
        self,
        session: UserSessionSchema,
        username: str,
        password: str,
        *,
        keep_me_logged_in: bool,
        context: RequestContextSchema,
    ) -> UserSessionSchema:
        details = await self._credentials.verify(username, password, context)
        return await self._sessions.mark_first_factor(
            session, details, keep_me_logged_in=keep_me_logged_in, amr=["pwd"]
        )

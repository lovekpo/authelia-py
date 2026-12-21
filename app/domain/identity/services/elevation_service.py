"""Session elevation: sensitive operations (registering/removing 2FA devices, changing
the password) require a recent proof of mailbox ownership via an emailed one-time code.
"""

from __future__ import annotations

import uuid

from app.domain.identity.repositories.identity_repository import IdentityRepository
from app.domain.identity.schemas.identity import ElevationStateSchema
from app.domain.notification.services.notification_service import NotificationService
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.session.schemas.session import AuthenticationLevel, UserSessionSchema
from app.domain.session.services.session_service import SessionService
from app.domain.user.schemas.user import UserDetailsSchema
from app.infrastructure.clock import utcnow
from app.infrastructure.config import ElevatedSessionConfig
from app.infrastructure.crypto import (
    constant_time_equals,
    random_code,
    storage_secret,
    token_digest,
)
from app.infrastructure.exceptions import (
    AuthenticationFailedError,
    ElevationRequiredError,
    UnauthorizedError,
)
from app.infrastructure.i18n import N_

INTENT_ELEVATION = "elevation"
MAX_CODE_ATTEMPTS = 5


def _code_digest(username: str, code: str) -> str:
    """HMAC of the code under a key derived from STORAGE_ENCRYPTION_KEY.

    A code has only ~40 bits of entropy (8 of 32 characters), so a plain SHA-256 in a
    leaked database is brute-forced offline; the key stays outside the database. The
    username binds a digest to its owner. Changing the storage key invalidates codes
    still outstanding (they live minutes).
    """
    return token_digest(f"{username}:{code}", "one-time-code:" + storage_secret())


class SecondFactorRequiredError(ElevationRequiredError):
    default_message = N_("Complete second factor authentication first.")


class ElevationService:
    def __init__(
        self,
        repo: IdentityRepository,
        notifications: NotificationService,
        sessions: SessionService,
        config: ElevatedSessionConfig,
    ) -> None:
        self._repo = repo
        self._notifications = notifications
        self._sessions = sessions
        self._config = config

    def state(self, session: UserSessionSchema) -> ElevationStateSchema:
        two_factor = session.level >= AuthenticationLevel.TWO_FACTOR
        skip = self._config.skip_second_factor and two_factor
        return ElevationStateSchema(
            elevated=self._sessions.is_elevated(session),
            expires_at=session.elevated_until
            if self._sessions.is_elevated(session)
            else None,
            skip=skip,
            require_second_factor=self._config.require_second_factor and not two_factor,
            can_skip_second_factor=self._config.skip_second_factor,
        )

    def require(self, session: UserSessionSchema) -> None:
        """Guard for sensitive operations."""
        if session.is_anonymous:
            raise UnauthorizedError
        state = self.state(session)
        if state.skip:
            return
        if state.require_second_factor:
            raise SecondFactorRequiredError
        if not state.elevated:
            raise ElevationRequiredError

    async def start(
        self, session: UserSessionSchema, portal_url: str, context: RequestContextSchema
    ) -> str:
        if session.is_anonymous:
            raise UnauthorizedError
        if self.state(session).require_second_factor:
            raise SecondFactorRequiredError
        code = random_code(self._config.characters)
        public_id = str(uuid.uuid4())
        now = utcnow()
        await self._repo.create_code(
            public_id=public_id,
            code_digest=_code_digest(session.username, code),
            username=session.username,
            intent=INTENT_ELEVATION,
            issued_at=now,
            expires_at=now + self._config.code_lifespan,
            issued_ip=context.remote_ip,
        )
        user = UserDetailsSchema(
            username=session.username,
            display_name=session.display_name,
            emails=session.emails,
            groups=session.groups,
        )
        await self._notifications.send_one_time_code(
            user,
            code=code,
            revoke_link=f"{portal_url}/revoke/one-time-code?id={public_id}",
            lifespan=self._config.code_lifespan,
            remote_ip=context.remote_ip,
        )
        return public_id

    async def finish(self, session: UserSessionSchema, code: str) -> None:
        if session.is_anonymous:
            raise UnauthorizedError
        now = utcnow()
        record = await self._repo.latest_code(session.username, INTENT_ELEVATION)
        if record is None or not record.usable(now):
            raise AuthenticationFailedError("no_usable_code")
        normalized = code.strip().upper().replace(" ", "").replace("-", "")
        if not constant_time_equals(
            _code_digest(session.username, normalized), record.code_digest
        ):
            await self._repo.register_code_attempt(
                record.public_id, MAX_CODE_ATTEMPTS, now
            )
            raise AuthenticationFailedError("wrong_code")
        if not await self._repo.consume_code(record.public_id, now):
            raise AuthenticationFailedError("code_race")
        await self._sessions.elevate(session, self._config.elevation_lifespan)

    async def revoke_code(self, public_id: str) -> bool:
        """Revoke a code from the email link (no session required)."""
        return await self._repo.revoke_code_by_public_id(public_id, utcnow())

    async def drop(self, session: UserSessionSchema) -> None:
        await self._sessions.revoke_elevation(session)

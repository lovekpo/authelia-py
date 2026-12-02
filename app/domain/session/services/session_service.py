from __future__ import annotations

import logging
from datetime import timedelta

from app.domain.session.repositories.session_repository import SessionRepository
from app.domain.session.schemas.cookie import SessionCookieSchema
from app.domain.session.schemas.session import AuthenticationLevel, UserSessionSchema
from app.domain.user.schemas.user import UserDetailsSchema
from app.domain.user.services.user_service import UserService
from app.infrastructure.clock import utcnow
from app.infrastructure.crypto import random_token

logger = logging.getLogger(__name__)


class SessionService:
    """Session lifecycle for one cookie domain: load, timeouts, factor upgrades, logout."""

    def __init__(
        self,
        repo: SessionRepository,
        cookie: SessionCookieSchema,
        refresh_interval: timedelta,
    ) -> None:
        self._repo = repo
        self._cookie = cookie
        self._refresh_interval = refresh_interval

    @property
    def cookie(self) -> SessionCookieSchema:
        return self._cookie

    def ttl(self, session: UserSessionSchema) -> timedelta:
        if session.keep_me_logged_in and self._cookie.remember_me_enabled:
            return self._cookie.remember_me
        return self._cookie.expiration

    def new_anonymous(self) -> UserSessionSchema:
        now = utcnow()
        return UserSessionSchema(
            session_id=random_token(32),
            cookie_domain=self._cookie.domain,
            created_at=now,
            last_activity_at=now,
        )

    async def load(self, session_id: str | None) -> UserSessionSchema | None:
        """The live session for ``session_id`` or None (unknown, other domain, inactive)."""
        if not session_id:
            return None
        session = await self._repo.get(session_id)
        if session is None or session.cookie_domain != self._cookie.domain:
            return None
        if self._inactive(session):
            logger.info("session for %s expired after inactivity", session.username)
            await self.destroy(session)
            return None
        return session

    def _inactive(self, session: UserSessionSchema) -> bool:
        if session.is_anonymous or session.keep_me_logged_in:
            return False
        inactivity = self._cookie.inactivity
        if inactivity <= timedelta(0):
            return False
        return utcnow() - session.last_activity_at > inactivity

    async def save(self, session: UserSessionSchema) -> None:
        await self._repo.save(session, int(self.ttl(session).total_seconds()))

    async def touch(self, session: UserSessionSchema) -> None:
        """Record activity (sliding inactivity window + TTL refresh)."""
        session.last_activity_at = utcnow()
        await self.save(session)

    async def destroy(self, session: UserSessionSchema) -> None:
        await self._repo.delete(session.session_id, session.username)

    async def destroy_all_for_user(
        self, username: str, keep: UserSessionSchema | None
    ) -> int:
        return await self._repo.delete_all_for_user(
            username, keep.session_id if keep else ""
        )

    async def _regenerate(self, session: UserSessionSchema) -> UserSessionSchema:
        """New session id on every privilege change (session fixation defence)."""
        await self._repo.delete(session.session_id, session.username)
        return session.model_copy(update={"session_id": random_token(32)})

    async def mark_first_factor(
        self,
        session: UserSessionSchema,
        user: UserDetailsSchema,
        *,
        keep_me_logged_in: bool,
        amr: list[str],
    ) -> UserSessionSchema:
        now = utcnow()
        if session.username and session.username != user.username:
            # Different user on the same browser: start from a clean session.
            session = self.new_anonymous()
        session = await self._regenerate(session)
        session.username = user.username
        session.display_name = user.display_name
        session.emails = list(user.emails)
        session.groups = list(user.groups)
        session.level = max(session.level, AuthenticationLevel.ONE_FACTOR)
        session.amr = sorted(set(session.amr) | set(amr))
        session.first_factor_at = now
        session.refreshed_at = now
        session.last_activity_at = now
        session.keep_me_logged_in = (
            keep_me_logged_in and self._cookie.remember_me_enabled
        )
        session.pending = {}
        await self.save(session)
        return session

    async def mark_second_factor(
        self, session: UserSessionSchema, amr: list[str]
    ) -> UserSessionSchema:
        now = utcnow()
        session = await self._regenerate(session)
        session.level = AuthenticationLevel.TWO_FACTOR
        session.amr = sorted(set(session.amr) | set(amr) | {"mfa"})
        session.second_factor_at = now
        session.last_activity_at = now
        await self.save(session)
        return session

    def is_elevated(self, session: UserSessionSchema) -> bool:
        return session.elevated_until is not None and session.elevated_until > utcnow()

    async def elevate(self, session: UserSessionSchema, lifespan: timedelta) -> None:
        session.elevated_until = utcnow() + lifespan
        await self.save(session)

    async def revoke_elevation(self, session: UserSessionSchema) -> None:
        session.elevated_until = None
        await self.save(session)

    async def refresh_user_if_due(
        self, session: UserSessionSchema, users: UserService
    ) -> UserSessionSchema | None:
        """Re-read groups/emails from the backend every ``refresh_interval``.

        Returns None (and destroys the session) when the user no longer exists or was
        disabled.
        """
        if session.is_anonymous:
            return session
        now = utcnow()
        if session.refreshed_at and now - session.refreshed_at < self._refresh_interval:
            return session
        details = await users.get_details(session.username)
        if details is None:
            logger.info(
                "user %s no longer exists; destroying session", session.username
            )
            await self.destroy(session)
            return None
        session.display_name = details.display_name
        session.emails = list(details.emails)
        session.groups = list(details.groups)
        session.refreshed_at = now
        await self.save(session)
        return session

"""Brute-force regulation: ban after too many failures within ``find_time``.

Per mode (``regulation.modes``) the subject is the username (``user``) or the client IP
(``ip``). A subject is banned when its latest ``max_retries`` attempts are all failures
(no success in between) and the oldest of them is within ``find_time`` of the newest.
The ban lasts ``ban_time`` from the newest failure. Attempts made while banned are
logged with ``banned=True`` and do not extend the ban.
"""

from __future__ import annotations

import logging
from datetime import datetime

from app.domain.regulation.repositories.authentication_log_repository import (
    AuthenticationLogRepository,
)
from app.domain.regulation.schemas.regulation import (
    AuthenticationAttemptSchema,
    RequestContextSchema,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.config import RegulationConfig
from app.infrastructure.exceptions import AuthenticationFailedError, StorageError

logger = logging.getLogger(__name__)


class UserBannedError(AuthenticationFailedError):
    def __init__(self, until: datetime) -> None:
        super().__init__("banned")
        self.until = until


class RegulationService:
    def __init__(
        self, repo: AuthenticationLogRepository, config: RegulationConfig
    ) -> None:
        self._repo = repo
        self._config = config

    @property
    def enabled(self) -> bool:
        return self._config.max_retries > 0

    async def banned_until(
        self, username: str, remote_ip: str | None = None
    ) -> datetime | None:
        """End of the longest active ban among the enabled modes (None = not banned)."""
        if not self.enabled:
            return None
        bans = []
        if "user" in self._config.modes:
            bans.append(await self._ban_end(username=username))
        if "ip" in self._config.modes and remote_ip:
            bans.append(await self._ban_end(remote_ip=remote_ip))
        active = [b for b in bans if b is not None]
        return max(active) if active else None

    async def _ban_end(
        self, *, username: str | None = None, remote_ip: str | None = None
    ) -> datetime | None:
        now = utcnow()
        since = now - self._config.find_time - self._config.ban_time
        attempts = await self._repo.recent(
            since, self._config.max_retries, username=username, remote_ip=remote_ip
        )
        if len(attempts) < self._config.max_retries:
            return None
        if any(a.successful for a in attempts):
            return None
        newest, oldest = attempts[0].time, attempts[-1].time
        if newest - oldest > self._config.find_time:
            return None
        until = newest + self._config.ban_time
        return until if until > now else None

    async def ensure_not_banned(
        self, username: str, context: RequestContextSchema
    ) -> None:
        """Raise ``UserBannedError`` (a generic auth failure) when the user is banned.

        Fail closed: if the log cannot be read the ``StorageError`` propagates (503).
        """
        until = await self.banned_until(username, context.remote_ip)
        if until is None:
            return
        logger.warning(
            "user %s (ip %s) is banned until %s",
            username,
            context.remote_ip,
            until.isoformat(),
        )
        await self._append(username, False, "ban", context, banned=True)
        raise UserBannedError(until)

    async def record(
        self,
        username: str,
        successful: bool,
        auth_type: str,
        context: RequestContextSchema,
    ) -> None:
        await self._append(username, successful, auth_type, context)

    async def _append(
        self,
        username: str,
        successful: bool,
        auth_type: str,
        context: RequestContextSchema,
        banned: bool = False,
    ) -> None:
        attempt = AuthenticationAttemptSchema(
            time=utcnow(),
            successful=successful,
            username=username,
            auth_type=auth_type,
            **context.model_dump(),
        )
        try:
            await self._repo.append(attempt, banned=banned)
        except StorageError:
            # Audit write failure must not turn a login into a 500; it is logged loudly.
            logger.error("failed to record authentication attempt for %s", username)

"""Brute-force regulation: ban after too many failures within ``find_time``.

Per mode (``regulation.modes``) the subject is the username (``user``) or the client IP
(``ip``). A subject is banned when its latest ``max_retries`` attempts are all failures
(no success in between) and the oldest of them is within ``find_time`` of the newest.
The ban lasts ``ban_time`` from the newest failure. Attempts made while banned are
logged with ``banned=True`` and do not extend the ban.

Administrators can also ban a username or IP by hand (always enforced, even with
``max_retries: 0``), and revoke bans: revoking ends manual bans and makes earlier
failures stop counting (``regulation_resets``), so an automatic ban lifts at once.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta

from app.domain.regulation.repositories.authentication_log_repository import (
    AuthenticationLogRepository,
)
from app.domain.regulation.repositories.ban_repository import BanRepository
from app.domain.regulation.schemas.regulation import (
    AuthenticationAttemptSchema,
    BanKind,
    BanSchema,
    ManualBanSchema,
    RequestContextSchema,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.config import RegulationConfig
from app.infrastructure.exceptions import AuthenticationFailedError, StorageError

logger = logging.getLogger(__name__)


# A manual ban without an expiry (until revoked).
PERMANENT = datetime.max


class UserBannedError(AuthenticationFailedError):
    def __init__(self, until: datetime) -> None:
        super().__init__("banned")
        self.until = until


class InvalidBanError(ValueError):
    """Bad administrator input (unknown kind, malformed IP, non-positive duration)."""


def normalize_subject(kind: BanKind, subject: str) -> str:
    subject = subject.strip()
    if not subject:
        raise InvalidBanError("subject is empty")
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(subject))
        except ValueError as exc:
            raise InvalidBanError(f"not an IP address: {subject}") from exc
    return subject


class RegulationService:
    def __init__(
        self,
        repo: AuthenticationLogRepository,
        config: RegulationConfig,
        bans: BanRepository,
    ) -> None:
        self._repo = repo
        self._config = config
        self._bans = bans

    @property
    def enabled(self) -> bool:
        return self._config.max_retries > 0

    def _automatic_modes(self) -> list[BanKind]:
        return list(self._config.modes) if self.enabled else []

    async def banned_until(
        self, username: str, remote_ip: str | None = None
    ) -> datetime | None:
        """End of the longest active ban (None = not banned, ``PERMANENT``)."""
        now = utcnow()
        subjects: list[tuple[BanKind, str]] = [("user", username)]
        if remote_ip:
            subjects.append(("ip", remote_ip))
        ends = [
            ban.expires_at or PERMANENT
            for ban in await self._bans.active_manual_bans(now, subjects)
        ]
        automatic = [s for s in subjects if s[0] in self._automatic_modes()]
        if automatic:
            resets = await self._bans.reset_times(automatic)
            for kind, subject in automatic:
                end = await self._ban_end(
                    kind, subject, now, resets.get((kind, subject))
                )
                if end is not None:
                    ends.append(end)
        return max(ends) if ends else None

    async def _ban_end(
        self, kind: BanKind, subject: str, now: datetime, reset_at: datetime | None
    ) -> datetime | None:
        attempts = await self._repo.recent(
            now - self._config.find_time - self._config.ban_time,
            self._config.max_retries,
            username=subject if kind == "user" else None,
            remote_ip=subject if kind == "ip" else None,
            after=reset_at,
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

    # ---- administration (CLI) ------------------------------------------------------

    async def list_bans(self, kind: BanKind | None = None) -> list[BanSchema]:
        now = utcnow()
        bans = [
            BanSchema(
                kind=ban.kind,
                subject=ban.subject,
                source="manual",
                until=ban.expires_at,
                reason=ban.reason,
            )
            for ban in await self._bans.active_manual_bans(now)
            if kind in (None, ban.kind)
        ]
        since = now - self._config.find_time - self._config.ban_time
        for mode in self._automatic_modes():
            if kind not in (None, mode):
                continue
            subjects = await self._repo.failing_subjects(since, by_ip=mode == "ip")
            resets = await self._bans.reset_times([(mode, s) for s in subjects])
            for subject in subjects:
                end = await self._ban_end(
                    mode, subject, now, resets.get((mode, subject))
                )
                if end is not None:
                    bans.append(
                        BanSchema(
                            kind=mode, subject=subject, source="regulation", until=end
                        )
                    )
        return bans

    async def add_ban(
        self,
        kind: BanKind,
        subject: str,
        duration: timedelta | None = None,
        reason: str = "",
    ) -> ManualBanSchema:
        if duration is not None and duration <= timedelta(0):
            raise InvalidBanError("duration must be positive")
        now = utcnow()
        ban = await self._bans.add_manual_ban(
            kind,
            normalize_subject(kind, subject),
            reason.strip(),
            now,
            now + duration if duration is not None else None,
        )
        logger.warning(
            "manual %s ban on %s until %s (%s)",
            ban.kind,
            ban.subject,
            ban.expires_at.isoformat() if ban.expires_at else "revoked",
            ban.reason or "no reason",
        )
        return ban

    async def revoke_ban(self, kind: BanKind, subject: str) -> bool:
        """End every ban on the subject. Returns whether one was active."""
        subject = normalize_subject(kind, subject)
        active = any(
            b.kind == kind and b.subject == subject for b in await self.list_bans(kind)
        )
        now = utcnow()
        await self._bans.revoke_manual_bans(kind, subject, now)
        await self._bans.reset(kind, subject, now)
        logger.warning("%s ban on %s revoked", kind, subject)
        return active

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

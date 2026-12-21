"""TOTP (RFC 6238) second factor: registration, verification with replay protection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import math
import os
import time
from datetime import timedelta

import pyotp
import segno

from app.domain.notification.services.notification_service import (
    DETAIL_METHOD,
    EVENT_SECOND_FACTOR_ADDED,
    EVENT_SECOND_FACTOR_REMOVED,
    NotificationService,
)
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.regulation.services.regulation_service import RegulationService
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.session_service import SessionService
from app.domain.totp.repositories.totp_repository import TOTPRepository, secret_aad
from app.domain.totp.schemas.totp import (
    TOTPConfigurationSchema,
    TOTPRegistrationSchema,
)
from app.domain.user.schemas.user import UserDetailsSchema
from app.infrastructure.clock import utcnow
from app.infrastructure.config import TOTPConfig
from app.infrastructure.crypto import DecryptionError, decrypt, encrypt
from app.infrastructure.exceptions import (
    AuthenticationFailedError,
    NotFoundError,
    ValidationError,
)
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)

PENDING_KEY = "totp_registration"
_REGISTRATION_LIFESPAN = timedelta(minutes=10)
_DIGESTS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


class TOTPNotConfiguredError(NotFoundError):
    default_message = N_("TOTP is not configured for this user.")


class TOTPRegistrationError(ValidationError):
    default_message = N_("No TOTP registration in progress or it has expired.")


def _user(session: UserSessionSchema) -> UserDetailsSchema:
    return UserDetailsSchema(
        username=session.username,
        display_name=session.display_name,
        emails=session.emails,
        groups=session.groups,
    )


def build_otp(secret: str, algorithm: str, digits: int, period: int) -> pyotp.TOTP:
    return pyotp.TOTP(
        secret, digits=digits, digest=_DIGESTS[algorithm], interval=period
    )


def matching_step(
    secret: str, algorithm: str, digits: int, period: int, token: str, skew: int
) -> int | None:
    """The time-step ``token`` belongs to (within ±skew), or None."""
    token = token.strip().replace(" ", "")
    if not token.isdigit() or len(token) != digits:
        return None
    otp = build_otp(secret, algorithm, digits, period)
    now = time.time()
    found: int | None = None
    for offset in range(-skew, skew + 1):
        at = now + offset * period
        # Evaluate every window (no early exit) to keep timing uniform.
        if hmac.compare_digest(otp.at(at), token):
            found = int(at // period)
    return found


class TOTPService:
    def __init__(
        self,
        repo: TOTPRepository,
        config: TOTPConfig,
        sessions: SessionService,
        regulation: RegulationService,
        notifications: NotificationService,
    ) -> None:
        self._repo = repo
        self._config = config
        self._sessions = sessions
        self._regulation = regulation
        self._notifications = notifications

    async def get(self, username: str) -> TOTPConfigurationSchema:
        config = await self._repo.get(username)
        if config is None:
            raise TOTPNotConfiguredError
        return config

    async def has_configuration(self, username: str) -> bool:
        return await self._repo.get(username) is not None

    # ---- registration --------------------------------------------------------------

    def _new_secret(self) -> str:
        nbytes = max(20, math.ceil(self._config.secret_size * 5 / 8))
        return base64.b32encode(os.urandom(nbytes)).decode().rstrip("=")

    async def start_registration(
        self, session: UserSessionSchema
    ) -> TOTPRegistrationSchema:
        cfg = self._config
        secret = self._new_secret()
        otp = build_otp(secret, cfg.algorithm, cfg.digits, cfg.period)
        url = otp.provisioning_uri(name=session.username, issuer_name=cfg.issuer)
        session.pending = {
            **session.pending,
            PENDING_KEY: {
                "secret": secret,
                "algorithm": cfg.algorithm,
                "digits": cfg.digits,
                "period": cfg.period,
                "expires_at": (utcnow() + _REGISTRATION_LIFESPAN).isoformat(),
            },
        }
        await self._sessions.save(session)
        return TOTPRegistrationSchema(
            secret=secret,
            otpauth_url=url,
            qr_svg=segno.make(url, error="m").svg_data_uri(scale=4),
            algorithm=cfg.algorithm,
            digits=cfg.digits,
            period=cfg.period,
        )

    async def finish_registration(self, session: UserSessionSchema, token: str) -> None:
        pending = session.pending.get(PENDING_KEY)
        if not pending or pending["expires_at"] < utcnow().isoformat():
            raise TOTPRegistrationError
        step = matching_step(
            pending["secret"],
            pending["algorithm"],
            pending["digits"],
            pending["period"],
            token,
            self._config.skew,
        )
        if step is None:
            raise AuthenticationFailedError("totp_registration_wrong_code")
        await self._repo.save(
            TOTPConfigurationSchema(
                username=session.username,
                issuer=self._config.issuer,
                algorithm=pending["algorithm"],
                digits=pending["digits"],
                period=pending["period"],
                secret=encrypt(
                    pending["secret"].encode(), aad=secret_aad(session.username)
                ),
            )
        )
        # The confirmation code itself cannot be replayed for sign-in.
        await self._repo.consume_step(session.username, step, utcnow())
        session.pending = {k: v for k, v in session.pending.items() if k != PENDING_KEY}
        await self._sessions.save(session)
        await self._notifications.send_event(
            _user(session), EVENT_SECOND_FACTOR_ADDED, {DETAIL_METHOD: "TOTP"}
        )

    async def cancel_registration(self, session: UserSessionSchema) -> None:
        session.pending = {k: v for k, v in session.pending.items() if k != PENDING_KEY}
        await self._sessions.save(session)

    async def delete(self, session: UserSessionSchema) -> None:
        if not await self._repo.delete(session.username):
            raise TOTPNotConfiguredError
        await self._notifications.send_event(
            _user(session), EVENT_SECOND_FACTOR_REMOVED, {DETAIL_METHOD: "TOTP"}
        )

    # ---- verification --------------------------------------------------------------

    async def verify(
        self, session: UserSessionSchema, token: str, context: RequestContextSchema
    ) -> None:
        """Regulated check of ``token``. Raises ``AuthenticationFailedError``."""
        username = session.username
        await self._regulation.ensure_not_banned(username, context)
        ok = await self._check(username, token)
        await self._regulation.record(username, ok, "totp", context)
        if not ok:
            raise AuthenticationFailedError("totp_invalid")

    async def _check(self, username: str, token: str) -> bool:
        config = await self._repo.get(username)
        if config is None:
            return False
        try:
            secret = decrypt(config.secret, aad=secret_aad(username)).decode()
        except DecryptionError:
            logger.error(
                "cannot decrypt TOTP secret for %s (wrong encryption key, a value "
                "moved from another row, or a pre-v1 value not yet upgraded: "
                "restart to run the startup upgrade)",
                username,
            )
            return False
        step = matching_step(
            secret,
            config.algorithm,
            config.digits,
            config.period,
            token,
            self._config.skew,
        )
        if step is None:
            return False
        if not await self._repo.consume_step(username, step, utcnow()):
            logger.warning("TOTP replay rejected for %s", username)
            return False
        return True

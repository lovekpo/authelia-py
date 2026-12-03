"""WebAuthn second factor and passkey sign-in (py_webauthn).

Ceremony challenges live in ``session.pending`` (server-side session) and are single
use: they are removed before the response is verified.
"""

from __future__ import annotations

import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.domain.notification.services.notification_service import (
    DETAIL_DESCRIPTION,
    DETAIL_METHOD,
    EVENT_SECOND_FACTOR_ADDED,
    EVENT_SECOND_FACTOR_REMOVED,
    NotificationService,
)
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.regulation.services.regulation_service import RegulationService
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.session_service import SessionService
from app.domain.user.schemas.user import UserDetailsSchema
from app.domain.webauthn.repositories.webauthn_repository import WebAuthnRepository
from app.domain.webauthn.schemas.webauthn import (
    NewWebAuthnCredentialSchema,
    RelyingPartySchema,
    WebAuthnAssertionResultSchema,
    WebAuthnCredentialSchema,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.config import WebAuthnConfig
from app.infrastructure.exceptions import (
    AuthenticationFailedError,
    NotFoundError,
    ValidationError,
)
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)

PENDING_REGISTRATION = "webauthn_registration"
PENDING_ASSERTION = "webauthn_assertion"
PENDING_PASSKEY = "webauthn_passkey"
_KNOWN_TRANSPORTS = {t.value for t in AuthenticatorTransport}


class CredentialNotFoundError(NotFoundError):
    default_message = N_("WebAuthn credential not found.")


class NoCredentialsError(NotFoundError):
    default_message = N_("No WebAuthn credentials are registered for this user.")


class CeremonyError(ValidationError):
    default_message = N_("No WebAuthn ceremony in progress or it has expired.")


class RegistrationFailedError(ValidationError):
    default_message = N_("The WebAuthn credential could not be verified.")


def _user(session: UserSessionSchema) -> UserDetailsSchema:
    return UserDetailsSchema(
        username=session.username,
        display_name=session.display_name,
        emails=session.emails,
        groups=session.groups,
    )


def _descriptor(credential: WebAuthnCredentialSchema) -> PublicKeyCredentialDescriptor:
    return PublicKeyCredentialDescriptor(
        id=base64url_to_bytes(credential.credential_id),
        transports=[
            AuthenticatorTransport(t)
            for t in credential.transport_list
            if t in _KNOWN_TRANSPORTS
        ],
    )


class WebAuthnService:
    def __init__(
        self,
        repo: WebAuthnRepository,
        config: WebAuthnConfig,
        sessions: SessionService,
        regulation: RegulationService,
        notifications: NotificationService,
    ) -> None:
        self._repo = repo
        self._config = config
        self._sessions = sessions
        self._regulation = regulation
        self._notifications = notifications

    # ---- pending ceremony state ----------------------------------------------------

    @property
    def _timeout(self) -> timedelta:
        return self._config.timeout

    async def _remember(
        self, session: UserSessionSchema, key: str, data: dict[str, Any]
    ) -> None:
        data["expires_at"] = (utcnow() + self._timeout).isoformat()
        session.pending = {**session.pending, key: data}
        await self._sessions.save(session)

    async def _take(self, session: UserSessionSchema, key: str) -> dict[str, Any]:
        """Pop the pending ceremony (single use) and check it has not expired."""
        data = session.pending.get(key)
        if data is None:
            raise CeremonyError
        session.pending = {k: v for k, v in session.pending.items() if k != key}
        await self._sessions.save(session)
        if datetime.fromisoformat(data["expires_at"]) < utcnow():
            raise CeremonyError
        return data

    @property
    def _uv(self) -> UserVerificationRequirement:
        return UserVerificationRequirement(self._config.user_verification)

    # ---- credentials management ----------------------------------------------------

    async def list_credentials(
        self, username: str, rp_id: str | None = None
    ) -> list[WebAuthnCredentialSchema]:
        return await self._repo.list_for_user(username, rp_id)

    async def has_credentials(self, username: str) -> bool:
        return bool(await self._repo.list_for_user(username))

    async def rename(self, username: str, id_: int, description: str) -> None:
        if not await self._repo.rename(username, id_, description.strip()):
            raise CredentialNotFoundError

    async def delete(self, session: UserSessionSchema, id_: int) -> None:
        if not await self._repo.delete(session.username, id_):
            raise CredentialNotFoundError
        await self._notifications.send_event(
            _user(session), EVENT_SECOND_FACTOR_REMOVED, {DETAIL_METHOD: "WebAuthn"}
        )

    async def _user_handle(self, rp_id: str, username: str) -> str:
        existing = await self._repo.get_user_handle(rp_id, username)
        if existing is not None:
            return existing
        handle = bytes_to_base64url(secrets.token_bytes(64))
        return await self._repo.create_user_handle(rp_id, username, handle)

    # ---- registration --------------------------------------------------------------

    async def registration_options(
        self, session: UserSessionSchema, rp: RelyingPartySchema, description: str
    ) -> dict[str, Any]:
        description = description.strip()
        if not description:
            raise ValidationError(N_("A description is required."))
        existing = await self._repo.list_for_user(session.username, rp.id)
        if any(c.description == description for c in existing):
            raise ValidationError(
                N_("A credential with this description already exists.")
            )
        handle = await self._user_handle(rp.id, session.username)
        resident = (
            ResidentKeyRequirement.PREFERRED
            if self._config.enable_passkey_login
            else ResidentKeyRequirement.DISCOURAGED
        )
        options = generate_registration_options(
            rp_id=rp.id,
            rp_name=rp.name,
            user_name=session.username,
            user_id=base64url_to_bytes(handle),
            user_display_name=session.display_name or session.username,
            timeout=int(self._timeout.total_seconds() * 1000),
            attestation=AttestationConveyancePreference(
                self._config.attestation_conveyance_preference
            ),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=resident, user_verification=self._uv
            ),
            exclude_credentials=[_descriptor(c) for c in existing],
        )
        await self._remember(
            session,
            PENDING_REGISTRATION,
            {
                "challenge": bytes_to_base64url(options.challenge),
                "description": description,
                "rp_id": rp.id,
            },
        )
        return json.loads(options_to_json(options))

    async def finish_registration(
        self, session: UserSessionSchema, rp: RelyingPartySchema, credential: dict
    ) -> None:
        pending = await self._take(session, PENDING_REGISTRATION)
        if pending["rp_id"] != rp.id:
            raise CeremonyError
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(pending["challenge"]),
                expected_rp_id=rp.id,
                expected_origin=rp.origin,
                require_user_verification=self._config.user_verification == "required",
            )
        except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
            logger.info("webauthn registration rejected: %s", exc)
            raise RegistrationFailedError from exc
        transports = credential.get("response", {}).get("transports") or []
        await self._repo.create(
            NewWebAuthnCredentialSchema(
                username=session.username,
                rp_id=rp.id,
                description=pending["description"],
                credential_id=bytes_to_base64url(verified.credential_id),
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
                aaguid=str(verified.aaguid or ""),
                attestation_type=str(getattr(verified.fmt, "value", verified.fmt)),
                transports=[t for t in transports if t in _KNOWN_TRANSPORTS],
                backup_eligible=verified.credential_device_type
                == CredentialDeviceType.MULTI_DEVICE,
                backup_state=bool(verified.credential_backed_up),
                discoverable=bool(
                    credential.get("clientExtensionResults", {})
                    .get("credProps", {})
                    .get("rk", self._config.enable_passkey_login)
                ),
            )
        )
        await self._notifications.send_event(
            _user(session),
            EVENT_SECOND_FACTOR_ADDED,
            {DETAIL_METHOD: "WebAuthn", DETAIL_DESCRIPTION: pending["description"]},
        )

    # ---- assertion (second factor) -------------------------------------------------

    async def assertion_options(
        self, session: UserSessionSchema, rp: RelyingPartySchema
    ) -> dict[str, Any]:
        credentials = await self._repo.list_for_user(session.username, rp.id)
        if not credentials:
            raise NoCredentialsError
        options = generate_authentication_options(
            rp_id=rp.id,
            timeout=int(self._timeout.total_seconds() * 1000),
            allow_credentials=[_descriptor(c) for c in credentials],
            user_verification=self._uv,
        )
        await self._remember(
            session,
            PENDING_ASSERTION,
            {"challenge": bytes_to_base64url(options.challenge), "rp_id": rp.id},
        )
        return json.loads(options_to_json(options))

    async def _verify(
        self,
        pending: dict[str, Any],
        rp: RelyingPartySchema,
        credential: dict,
        stored: WebAuthnCredentialSchema,
        require_uv: bool,
    ) -> bool:
        """Verify an assertion against ``stored``; returns user_verified."""
        try:
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(pending["challenge"]),
                expected_rp_id=rp.id,
                expected_origin=rp.origin,
                credential_public_key=stored.public_key,
                credential_current_sign_count=stored.sign_count,
                require_user_verification=require_uv,
            )
        except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
            logger.info("webauthn assertion rejected: %s", exc)
            raise AuthenticationFailedError("webauthn_invalid") from exc
        await self._repo.record_use(
            stored.credential_id,
            verified.new_sign_count,
            bool(verified.credential_backed_up),
            utcnow(),
        )
        return bool(verified.user_verified)

    async def verify_assertion(
        self,
        session: UserSessionSchema,
        rp: RelyingPartySchema,
        credential: dict,
        context: RequestContextSchema,
    ) -> WebAuthnAssertionResultSchema:
        """Regulated second-factor assertion for the session's user."""
        username = session.username
        await self._regulation.ensure_not_banned(username, context)
        ok = False
        user_verified = False
        try:
            pending = await self._take(session, PENDING_ASSERTION)
            stored = await self._repo.get_by_credential_id(
                str(credential.get("id", ""))
            )
            if stored is None or stored.username != username or stored.rp_id != rp.id:
                raise AuthenticationFailedError("webauthn_unknown_credential")
            user_verified = await self._verify(
                pending,
                rp,
                credential,
                stored,
                self._config.user_verification == "required",
            )
            ok = True
        except CeremonyError as exc:
            raise AuthenticationFailedError("webauthn_no_challenge") from exc
        finally:
            await self._regulation.record(username, ok, "webauthn", context)
        return WebAuthnAssertionResultSchema(
            username=username, user_verified=user_verified
        )

    # ---- passkey (first factor) ----------------------------------------------------

    async def passkey_options(
        self, session: UserSessionSchema, rp: RelyingPartySchema
    ) -> dict[str, Any]:
        options = generate_authentication_options(
            rp_id=rp.id,
            timeout=int(self._timeout.total_seconds() * 1000),
            allow_credentials=[],
            user_verification=self._uv,
        )
        await self._remember(
            session,
            PENDING_PASSKEY,
            {"challenge": bytes_to_base64url(options.challenge), "rp_id": rp.id},
        )
        return json.loads(options_to_json(options))

    async def verify_passkey(
        self,
        session: UserSessionSchema,
        rp: RelyingPartySchema,
        credential: dict,
        context: RequestContextSchema,
    ) -> WebAuthnAssertionResultSchema:
        """Resolve the user from a discoverable credential and verify the assertion."""
        try:
            pending = await self._take(session, PENDING_PASSKEY)
        except CeremonyError as exc:
            raise AuthenticationFailedError("passkey_no_challenge") from exc
        stored = await self._repo.get_by_credential_id(str(credential.get("id", "")))
        if stored is None or stored.rp_id != rp.id:
            raise AuthenticationFailedError("passkey_unknown_credential")
        handle = (credential.get("response") or {}).get("userHandle")
        if handle:
            owner = await self._repo.username_for_handle(rp.id, handle)
            if owner != stored.username:
                raise AuthenticationFailedError("passkey_handle_mismatch")
        username = stored.username
        await self._regulation.ensure_not_banned(username, context)
        ok = False
        try:
            user_verified = await self._verify(pending, rp, credential, stored, False)
            ok = True
        finally:
            await self._regulation.record(username, ok, "passkey", context)
        return WebAuthnAssertionResultSchema(
            username=username, user_verified=user_verified
        )

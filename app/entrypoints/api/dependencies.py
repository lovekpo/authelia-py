"""FastAPI composition root: infrastructure clients → repositories → services.

Only this module (and ``main.py`` / CLI entrypoints) touches DB sessions and Redis
clients. Endpoints receive services through the ``*ServiceDep`` aliases.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.authentication.services.first_factor_service import (
    CredentialService,
    FirstFactorService,
)
from app.domain.authorization.services.authorizer import Authorizer
from app.domain.authorization.services.authz_service import AuthzService
from app.domain.duo.repositories.duo_client import DuoAPIClient
from app.domain.duo.repositories.duo_device_repository import (
    DuoDeviceRepository,
)
from app.domain.duo.services.duo_service import DuoService
from app.domain.identity.repositories.identity_repository import IdentityRepository
from app.domain.identity.services.elevation_service import ElevationService
from app.domain.identity.services.password_reset_service import PasswordResetService
from app.domain.notification.repositories.filesystem_notifier import FilesystemNotifier
from app.domain.notification.repositories.smtp_notifier import SMTPNotifier
from app.domain.notification.services.notification_service import (
    NotificationService,
    Notifier,
)
from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.services.bearer_authz_service import BearerAuthzService
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.preference.repositories.preference_repository import (
    PreferenceRepository,
)
from app.domain.preference.services.preference_service import PreferenceService
from app.domain.preference.services.second_factor_inventory_service import (
    SecondFactorInventoryService,
)
from app.domain.regulation.repositories.authentication_log_repository import (
    AuthenticationLogRepository,
)
from app.domain.regulation.repositories.ban_repository import BanRepository
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.regulation.services.regulation_service import RegulationService
from app.domain.session.repositories.session_repository import SessionRepository
from app.domain.session.schemas.cookie import SessionCookieSchema
from app.domain.session.schemas.session import AuthenticationLevel, UserSessionSchema
from app.domain.session.services.account_chooser import AccountChooserService
from app.domain.session.services.cookie_resolver import CookieResolver
from app.domain.session.services.session_service import SessionService
from app.domain.totp.repositories.totp_repository import TOTPRepository
from app.domain.totp.services.totp_service import TOTPService
from app.domain.user.repositories.file_user_repository import FileUserRepository
from app.domain.user.repositories.ldap_user_repository import LDAPUserRepository
from app.domain.user.repositories.user_backend import UserBackend
from app.domain.user.services.password_policy import PasswordPolicyService
from app.domain.user.services.user_service import UserService
from app.domain.webauthn.repositories.webauthn_repository import (
    WebAuthnRepository,
)
from app.domain.webauthn.schemas.webauthn import RelyingPartySchema
from app.domain.webauthn.services.webauthn_service import WebAuthnService
from app.infrastructure.config import settings
from app.infrastructure.database import get_db_session
from app.infrastructure.exceptions import UnauthorizedError, ValidationError
from app.infrastructure.i18n import N_
from app.infrastructure.redis import get_redis
from app.infrastructure.templating import template_env

DBSession = Annotated[AsyncSession, Depends(get_db_session)]
RedisClient = Annotated[Redis, Depends(get_redis)]


# --- request metadata ---------------------------------------------------------------


@lru_cache(maxsize=1)
def _trusted_proxy_networks() -> tuple[
    ipaddress.IPv4Network | ipaddress.IPv6Network, ...
]:
    return tuple(
        ipaddress.ip_network(c, strict=False) for c in settings.server.trusted_proxies
    )


def _is_trusted(address: str | None) -> bool:
    if not address:
        return False
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in _trusted_proxy_networks())


def is_from_trusted_proxy(request: Request) -> bool:
    return _is_trusted(request.client.host if request.client else None)


def client_ip(request: Request) -> str | None:
    """The real client IP.

    ``X-Forwarded-For`` is read only when the socket peer is a trusted proxy, and then
    from the right: the first hop that is *not* a trusted proxy is the client. Entries a
    caller prepends sit further left and are ignored.
    """
    peer = request.client.host if request.client else None
    if not _is_trusted(peer):
        return peer
    hops = [
        h.strip()
        for h in request.headers.get("x-forwarded-for", "").split(",")
        if h.strip()
    ]
    for hop in reversed(hops):
        if not _is_trusted(hop):
            return hop
    return hops[0] if hops else peer


def forwarded_host(request: Request) -> str:
    if is_from_trusted_proxy(request) and (
        host := request.headers.get("x-forwarded-host")
    ):
        return host.split(",")[0].strip()
    return request.headers.get("host", request.url.netloc)


def forwarded_proto(request: Request) -> str:
    if is_from_trusted_proxy(request) and (
        proto := request.headers.get("x-forwarded-proto")
    ):
        return proto.split(",")[0].strip().lower()
    return request.url.scheme


def get_request_context(request: Request) -> RequestContextSchema:
    return RequestContextSchema(
        remote_ip=client_ip(request),
        request_uri=str(request.url.path)[:1024],
        request_method=request.method,
    )


RequestContext = Annotated[RequestContextSchema, Depends(get_request_context)]


# --- configuration-derived singletons ---------------------------------------------------


@lru_cache(maxsize=1)
def get_cookie_resolver() -> CookieResolver:
    return CookieResolver(settings.session)


@lru_cache(maxsize=1)
def get_authorizer() -> Authorizer:
    return Authorizer(settings.access_control)


CookieResolverDep = Annotated[CookieResolver, Depends(get_cookie_resolver)]


class HostNotConfiguredError(ValidationError):
    default_message = N_(
        "This host is not covered by any configured session cookie domain."
    )


def get_session_cookie(
    request: Request, resolver: CookieResolverDep
) -> SessionCookieSchema:
    """The cookie domain for the portal host serving this request."""
    cookie = resolver.for_host(forwarded_host(request))
    if cookie is None:
        raise HostNotConfiguredError
    return cookie


SessionCookie = Annotated[SessionCookieSchema, Depends(get_session_cookie)]


def portal_url(request: Request, cookie: SessionCookie) -> str:
    return cookie.authelia_url


PortalURL = Annotated[str, Depends(portal_url)]


# --- user backend / notifier ----------------------------------------------------------


def build_user_backend() -> UserBackend:
    backend = settings.authentication_backend
    if backend.ldap is not None:
        return LDAPUserRepository(backend.ldap)
    assert backend.file is not None  # guaranteed by the config validator
    return FileUserRepository(backend.file)


def build_notifier() -> Notifier:
    if settings.notifier.smtp is not None:
        return SMTPNotifier(settings.notifier.smtp)
    assert settings.notifier.filesystem is not None
    return FilesystemNotifier(settings.notifier.filesystem.filename)


def get_user_backend() -> UserBackend:
    return build_user_backend()


def get_user_service(
    backend: Annotated[UserBackend, Depends(get_user_backend)],
) -> UserService:
    return UserService(backend, PasswordPolicyService(settings.password_policy))


def get_notification_service() -> NotificationService:
    return NotificationService(build_notifier(), template_env)


UserServiceDep = Annotated[UserService, Depends(get_user_service)]
NotificationServiceDep = Annotated[
    NotificationService, Depends(get_notification_service)
]


# --- service factories ----------------------------------------------------------------


def get_session_service(redis: RedisClient, cookie: SessionCookie) -> SessionService:
    return SessionService(
        SessionRepository(redis, settings.session.key_prefix),
        cookie,
        settings.authentication_backend.refresh_interval,
    )


SessionServiceDep = Annotated[SessionService, Depends(get_session_service)]


def get_account_chooser_service(
    sessions: SessionServiceDep, users: UserServiceDep
) -> AccountChooserService:
    return AccountChooserService(sessions, users)


AccountChooserDep = Annotated[
    AccountChooserService, Depends(get_account_chooser_service)
]


def get_regulation_service(session: DBSession) -> RegulationService:
    return RegulationService(
        AuthenticationLogRepository(session),
        settings.regulation,
        BanRepository(session),
    )


RegulationServiceDep = Annotated[RegulationService, Depends(get_regulation_service)]


def get_credential_service(
    users: UserServiceDep, regulation: RegulationServiceDep
) -> CredentialService:
    return CredentialService(users, regulation)


CredentialServiceDep = Annotated[CredentialService, Depends(get_credential_service)]


def get_first_factor_service(
    credentials: CredentialServiceDep, sessions: SessionServiceDep
) -> FirstFactorService:
    return FirstFactorService(credentials, sessions)


def get_preference_service(session: DBSession) -> PreferenceService:
    return PreferenceService(
        PreferenceRepository(session),
        settings.available_second_factor_methods,
        settings.default_2fa_method,
    )


def get_password_reset_service(
    session: DBSession, users: UserServiceDep, notifications: NotificationServiceDep
) -> PasswordResetService:
    return PasswordResetService(
        IdentityRepository(session),
        users,
        notifications,
        settings.identity_validation.reset_password,
    )


def get_elevation_service(
    session: DBSession,
    notifications: NotificationServiceDep,
    sessions: SessionServiceDep,
) -> ElevationService:
    return ElevationService(
        IdentityRepository(session),
        notifications,
        sessions,
        settings.identity_validation.elevated_session,
    )


def get_authz_service() -> AuthzService:
    return AuthzService(get_authorizer())


FirstFactorServiceDep = Annotated[FirstFactorService, Depends(get_first_factor_service)]
PreferenceServiceDep = Annotated[PreferenceService, Depends(get_preference_service)]
PasswordResetServiceDep = Annotated[
    PasswordResetService, Depends(get_password_reset_service)
]
ElevationServiceDep = Annotated[ElevationService, Depends(get_elevation_service)]
AuthzServiceDep = Annotated[AuthzService, Depends(get_authz_service)]


def get_bearer_authz_service(session: DBSession) -> BearerAuthzService | None:
    """Bearer (OIDC access token) authorization; None when no provider is configured."""
    if settings.oidc is None:
        return None
    return BearerAuthzService(
        OIDCRepository(session),
        ClientRegistry.for_config(settings.oidc),
        hmac_secret=settings.oidc_hmac_secret.get_secret_value(),
    )


BearerAuthzServiceDep = Annotated[
    BearerAuthzService | None, Depends(get_bearer_authz_service)
]


# --- current session ------------------------------------------------------------------


type SessionServiceFactory = Callable[[SessionCookieSchema], SessionService]


def get_session_service_factory(redis: RedisClient) -> SessionServiceFactory:
    """For callers whose cookie domain is not the request host (forward-auth)."""

    def build(cookie: SessionCookieSchema) -> SessionService:
        return SessionService(
            SessionRepository(redis, settings.session.key_prefix),
            cookie,
            settings.authentication_backend.refresh_interval,
        )

    return build


SessionServiceFactoryDep = Annotated[
    SessionServiceFactory, Depends(get_session_service_factory)
]


async def load_active_session(
    sessions: SessionService, users: UserService, session_id: str | None
) -> UserSessionSchema:
    """The live session (a fresh, unsaved anonymous one when there is none).

    Authenticated sessions are refreshed from the user backend every
    ``refresh_interval`` and their activity timestamp is bumped.
    """
    session = await sessions.load(session_id)
    if session is None:
        return sessions.new_anonymous()
    if session.is_anonymous:
        return session
    refreshed = await sessions.refresh_user_if_due(session, users)
    if refreshed is None:
        return sessions.new_anonymous()
    await sessions.touch(refreshed)
    return refreshed


async def get_current_session(
    request: Request, sessions: SessionServiceDep, users: UserServiceDep
) -> UserSessionSchema:
    return await load_active_session(
        sessions, users, request.cookies.get(sessions.cookie.name)
    )


CurrentSession = Annotated[UserSessionSchema, Depends(get_current_session)]


def require_one_factor(session: CurrentSession) -> UserSessionSchema:
    if session.level < AuthenticationLevel.ONE_FACTOR:
        raise UnauthorizedError
    return session


def require_two_factor(session: CurrentSession) -> UserSessionSchema:
    if session.level < AuthenticationLevel.TWO_FACTOR:
        raise UnauthorizedError
    return session


OneFactorSession = Annotated[UserSessionSchema, Depends(require_one_factor)]
TwoFactorSession = Annotated[UserSessionSchema, Depends(require_two_factor)]


def require_elevated(
    session: OneFactorSession, elevation: ElevationServiceDep
) -> UserSessionSchema:
    elevation.require(session)
    return session


ElevatedSession = Annotated[UserSessionSchema, Depends(require_elevated)]


# --- second factor --------------------------------------------------------------------


def get_totp_service(
    session: DBSession,
    sessions: SessionServiceDep,
    regulation: RegulationServiceDep,
    notifications: NotificationServiceDep,
) -> TOTPService:
    return TOTPService(
        TOTPRepository(session), settings.totp, sessions, regulation, notifications
    )


def get_webauthn_service(
    session: DBSession,
    sessions: SessionServiceDep,
    regulation: RegulationServiceDep,
    notifications: NotificationServiceDep,
) -> WebAuthnService:
    return WebAuthnService(
        WebAuthnRepository(session),
        settings.webauthn,
        sessions,
        regulation,
        notifications,
    )


def get_relying_party(cookie: SessionCookie) -> RelyingPartySchema:
    """WebAuthn RP: the cookie domain, with the portal URL as the origin."""
    return RelyingPartySchema(
        id=cookie.domain,
        name=settings.webauthn.display_name,
        origin=cookie.authelia_url,
    )


def get_duo_api_client() -> DuoAPIClient:
    return DuoAPIClient(settings.duo_api)


def get_duo_service(
    session: DBSession,
    regulation: RegulationServiceDep,
    client: Annotated[DuoAPIClient, Depends(get_duo_api_client)],
) -> DuoService:
    return DuoService(
        client, DuoDeviceRepository(session), regulation, settings.duo_api
    )


def get_inventory_service(
    session: DBSession, preferences: PreferenceServiceDep
) -> SecondFactorInventoryService:
    return SecondFactorInventoryService(
        TOTPRepository(session),
        WebAuthnRepository(session),
        DuoDeviceRepository(session),
        preferences,
        duo_enabled=settings.duo_api.enabled,
    )


TOTPServiceDep = Annotated[TOTPService, Depends(get_totp_service)]
WebAuthnServiceDep = Annotated[WebAuthnService, Depends(get_webauthn_service)]
RelyingParty = Annotated[RelyingPartySchema, Depends(get_relying_party)]
DuoServiceDep = Annotated[DuoService, Depends(get_duo_service)]
InventoryServiceDep = Annotated[
    SecondFactorInventoryService, Depends(get_inventory_service)
]

"""Composition root for the OIDC provider (extends app.entrypoints.api.dependencies)."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.services.authorize_service import AuthorizeService
from app.domain.oidc.services.claims import ClaimsResolver
from app.domain.oidc.services.client_auth import ClientAuthenticator
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.oidc.services.keys import KeyManager
from app.domain.oidc.services.token_service import TokenService
from app.entrypoints.api.dependencies import (
    DBSession,
    SessionCookie,
    UserServiceDep,
)
from app.infrastructure.config import OIDCConfig, settings
from app.infrastructure.exceptions import NotFoundError

# Per config object so an ephemeral development key stays stable per process. The
# config is kept alongside: a collected config's id() could be reused by a new one.
_key_managers: dict[int, tuple[OIDCConfig, KeyManager]] = {}


def require_oidc() -> OIDCConfig:
    """Every OIDC route 404s when no provider is configured."""
    if settings.oidc is None:
        raise NotFoundError
    return settings.oidc


OIDCConfigDep = Annotated[OIDCConfig, Depends(require_oidc)]


def get_key_manager(config: OIDCConfigDep) -> KeyManager:
    cached = _key_managers.get(id(config))
    if cached is not None and cached[0] is config:
        return cached[1]
    manager = KeyManager.from_config(
        config, allow_ephemeral=settings.app_env != "production"
    )
    _key_managers[id(config)] = (config, manager)
    return manager


def get_client_registry(config: OIDCConfigDep) -> ClientRegistry:
    return ClientRegistry.for_config(config)


def get_issuer(cookie: SessionCookie) -> str:
    """The issuer is the portal URL of the cookie domain serving this host.

    A host outside every cookie domain is refused rather than echoed back: an issuer
    taken from the Host header would let a caller choose the audience accepted for
    ``private_key_jwt`` assertions and the URLs published by discovery.
    """
    return cookie.authelia_url


KeyManagerDep = Annotated[KeyManager, Depends(get_key_manager)]
ClientRegistryDep = Annotated[ClientRegistry, Depends(get_client_registry)]
Issuer = Annotated[str, Depends(get_issuer)]


def get_authorize_service(
    session: DBSession,
    config: OIDCConfigDep,
    registry: ClientRegistryDep,
    issuer: Issuer,
) -> AuthorizeService:
    return AuthorizeService(
        OIDCRepository(session),
        registry,
        config,
        issuer=issuer,
        hmac_secret=settings.oidc_hmac_secret.get_secret_value(),
    )


def get_client_authenticator(
    session: DBSession, registry: ClientRegistryDep, issuer: Issuer
) -> ClientAuthenticator:
    return ClientAuthenticator(
        registry,
        OIDCRepository(session),
        issuer=issuer,
        hmac_secret=settings.oidc_hmac_secret.get_secret_value(),
    )


ClientAuthenticatorDep = Annotated[
    ClientAuthenticator, Depends(get_client_authenticator)
]


def get_claims_resolver(config: OIDCConfigDep) -> ClaimsResolver:
    return ClaimsResolver(config)


ClaimsResolverDep = Annotated[ClaimsResolver, Depends(get_claims_resolver)]


def get_token_service(
    session: DBSession,
    config: OIDCConfigDep,
    registry: ClientRegistryDep,
    clients: ClientAuthenticatorDep,
    keys: KeyManagerDep,
    users: UserServiceDep,
    issuer: Issuer,
) -> TokenService:
    return TokenService(
        OIDCRepository(session),
        registry,
        clients,
        keys,
        users,
        config,
        issuer=issuer,
        hmac_secret=settings.oidc_hmac_secret.get_secret_value(),
    )


AuthorizeServiceDep = Annotated[AuthorizeService, Depends(get_authorize_service)]
TokenServiceDep = Annotated[TokenService, Depends(get_token_service)]

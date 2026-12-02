"""OIDC access tokens as forward-auth credentials (``Authorization: Bearer …``).

A token is accepted for a protected URL only when:

* it is an active access token issued by this provider (opaque ``authelia_at_`` value),
* it was granted the ``authelia.bearer.authz`` scope,
* its client is still registered and still allowed that scope, and
* the URL falls under an audience granted to the token *and* registered for the
  client (same scheme and host; the audience path is a path-segment prefix).

User tokens authenticate as that user (two-factor when the grant's ``amr`` shows MFA);
``client_credentials`` tokens authenticate as the client (``oauth2:client:<id>``).
"""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import BaseModel

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.schemas.oidc import TokenKind
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.oidc.services.errors import InvalidTokenError
from app.domain.oidc.services.token_service import ACCESS_PREFIX
from app.infrastructure.clock import utcnow
from app.infrastructure.config import BEARER_AUTHZ_SCOPE
from app.infrastructure.crypto import token_digest


class BearerPrincipalSchema(BaseModel):
    username: str = ""
    client_id: str
    client_credentials: bool = False
    multi_factor: bool = False


def is_access_token(value: str) -> bool:
    """Only our own access tokens are handled; other bearer tokens are left alone."""
    return value.startswith(ACCESS_PREFIX)


def audience_matches(audience: str, url: str) -> bool:
    allowed, target = urlsplit(audience), urlsplit(url)
    if not allowed.hostname or not target.hostname:
        return False
    if (allowed.scheme.lower(), allowed.hostname) != (
        target.scheme.lower(),
        target.hostname,
    ):
        return False
    base = allowed.path.rstrip("/")
    path = target.path or "/"
    return not base or path == base or path.startswith(base + "/")


class BearerAuthzService:
    def __init__(
        self, repo: OIDCRepository, registry: ClientRegistry, *, hmac_secret: str
    ) -> None:
        self._repo = repo
        self._registry = registry
        self._secret = hmac_secret

    async def authenticate(self, token: str, target_url: str) -> BearerPrincipalSchema:
        """Raises ``InvalidTokenError`` when the token may not be used for ``target_url``."""
        record = await self._repo.get_token(token_digest(token, self._secret))
        if (
            record is None
            or record.kind is not TokenKind.ACCESS
            or not record.active(utcnow())
        ):
            raise InvalidTokenError
        if BEARER_AUTHZ_SCOPE not in record.scopes:
            raise InvalidTokenError(
                f"The access token was not granted the {BEARER_AUTHZ_SCOPE} scope."
            )
        client = self._registry.get(record.client_id)
        if client is None or BEARER_AUTHZ_SCOPE not in client.scopes:
            raise InvalidTokenError("The client may no longer authorize requests.")
        granted = [a for a in record.audience if audience_matches(a, target_url)]
        registered = [a for a in client.audience if audience_matches(a, target_url)]
        if not granted or not registered:
            raise InvalidTokenError(
                "The access token audience does not cover the requested URL."
            )
        if record.extra.get("client_credentials") or not record.username:
            return BearerPrincipalSchema(
                client_id=client.client_id, client_credentials=True
            )
        # The session adds "mfa" to amr once a second factor completes; a passkey-only
        # login ("hwk" alone) is still a single factor.
        return BearerPrincipalSchema(
            username=record.username,
            client_id=client.client_id,
            multi_factor="mfa" in (record.extra.get("amr") or []),
        )

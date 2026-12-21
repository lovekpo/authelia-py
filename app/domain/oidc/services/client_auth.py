"""Client authentication at the token, introspection, revocation and PAR endpoints.

Methods (RFC 6749 §2.3, RFC 7523 §2.2, OIDC Core §9): ``client_secret_basic``,
``client_secret_post``, ``private_key_jwt`` and ``none`` (public clients). A client
must use the method it is registered for; failures never say which part was wrong.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import uuid
from typing import Any
from urllib.parse import unquote

from joserfc import jwt
from joserfc.errors import JoseError

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.schemas.oidc import TokenKind, TokenRecordSchema
from app.domain.oidc.services.authorize_service import from_epoch
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.oidc.services.errors import InvalidClientError, InvalidRequestError
from app.domain.user.services.password_hashing import (
    UnsupportedHashError,
    verify_secret,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.config import OIDCClientConfig
from app.infrastructure.crypto import token_digest

logger = logging.getLogger(__name__)

TOKEN_PATH = "/api/oidc/token"
INTROSPECTION_PATH = "/api/oidc/introspection"
REVOCATION_PATH = "/api/oidc/revocation"
PAR_PATH = "/api/oidc/pushed-authorization-request"

JWT_BEARER_ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_ALGORITHMS = ["RS256", "PS256", "ES256"]
# Clock skew tolerated on exp / nbf / iat of client assertions.
_ASSERTION_LEEWAY_SECONDS = 30
# Assertions must be short-lived: a jti is remembered until its exp.
_ASSERTION_MAX_LIFETIME_SECONDS = 3600


def _unverified_claims(assertion: str) -> dict[str, Any]:
    try:
        payload = assertion.split(".")[1]
        decoded = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except (IndexError, ValueError, binascii.Error) as exc:
        raise InvalidClientError from exc
    if not isinstance(decoded, dict):
        raise InvalidClientError
    return decoded


class ClientAuthenticator:
    def __init__(
        self,
        registry: ClientRegistry,
        repo: OIDCRepository,
        *,
        issuer: str,
        hmac_secret: str,
    ) -> None:
        self._registry = registry
        self._repo = repo
        self._issuer = issuer.rstrip("/")
        self._secret = hmac_secret

    async def authenticate(
        self,
        form: dict[str, str],
        authorization: str | None,
        endpoint_path: str,
        *,
        allow_public: bool = True,
    ) -> OIDCClientConfig:
        """The calling client, or ``InvalidClientError``.

        ``allow_public=False`` refuses public clients (``none``): endpoints such as
        introspection (RFC 7662 §2.1) require real client authentication.
        """
        assertion_type = form.get("client_assertion_type")
        assertion = form.get("client_assertion")
        basic = bool(authorization and authorization.lower().startswith("basic "))
        if assertion_type or assertion:
            if basic or form.get("client_secret"):
                raise InvalidRequestError(
                    "Use exactly one client authentication method."
                )
            if assertion_type != JWT_BEARER_ASSERTION or not assertion:
                raise InvalidClientError
            return await self._private_key_jwt(form, assertion, endpoint_path)
        if basic:
            assert authorization is not None
            client_id, secret = self._basic_credentials(authorization)
            if form.get("client_id") and form["client_id"] != client_id:
                raise InvalidClientError
            return self._secret_client(client_id, secret, "client_secret_basic")
        if form.get("client_secret"):
            return self._secret_client(
                form.get("client_id"), form["client_secret"], "client_secret_post"
            )
        if not allow_public:
            logger.info(
                "oidc: public client %r refused at %s",
                form.get("client_id"),
                endpoint_path,
            )
            raise InvalidClientError
        return self._registered(form.get("client_id"), "none")

    @staticmethod
    def _basic_credentials(authorization: str) -> tuple[str, str]:
        try:
            decoded = base64.b64decode(
                authorization[6:].strip(), validate=True
            ).decode()
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise InvalidClientError from exc
        raw_id, sep, raw_secret = decoded.partition(":")
        if not sep:
            raise InvalidClientError
        # RFC 6749 §2.3.1: both parts are form-urlencoded before base64.
        return unquote(raw_id), unquote(raw_secret)

    def _registered(self, client_id: str | None, method: str) -> OIDCClientConfig:
        client = self._registry.get(client_id)
        if client is None:
            logger.info("oidc: unknown client %r", client_id)
            raise InvalidClientError
        if client.token_endpoint_auth_method != method:
            logger.info(
                "oidc: client %r used %s, registered %s",
                client.client_id,
                method,
                client.token_endpoint_auth_method,
            )
            raise InvalidClientError
        return client

    def _secret_client(
        self, client_id: str | None, secret: str, method: str
    ) -> OIDCClientConfig:
        client = self._registered(client_id, method)
        try:
            ok = verify_secret(secret, client.client_secret.get_secret_value())
        except UnsupportedHashError:
            logger.error("oidc: client %r has an unsupported secret hash", client_id)
            ok = False
        if not ok:
            raise InvalidClientError
        return client

    async def _private_key_jwt(
        self, form: dict[str, str], assertion: str, endpoint_path: str
    ) -> OIDCClientConfig:
        """RFC 7523 §3: iss = sub = client_id, aud = this server, exp, single-use jti."""
        client_id = _unverified_claims(assertion).get("iss")
        if not isinstance(client_id, str):
            raise InvalidClientError
        if form.get("client_id") and form["client_id"] != client_id:
            raise InvalidClientError
        client = self._registered(client_id, "private_key_jwt")
        algorithms = (
            [client.token_endpoint_auth_signing_alg]
            if client.token_endpoint_auth_signing_alg
            else sorted({k.algorithm for k in client.public_keys})
        )
        keys = self._registry.public_keys(client.client_id)
        audiences = sorted(
            {self._issuer, self._issuer + TOKEN_PATH, self._issuer + endpoint_path}
        )
        registry = jwt.JWTClaimsRegistry(
            leeway=_ASSERTION_LEEWAY_SECONDS,
            iss={"essential": True, "value": client.client_id},
            sub={"essential": True, "value": client.client_id},
            aud={"essential": True, "values": audiences},
            exp={"essential": True},
            jti={"essential": True},
        )
        try:
            token = jwt.decode(assertion, keys, algorithms=algorithms)
            registry.validate(token.claims)
        except (JoseError, ValueError) as exc:
            logger.info("oidc: client %r assertion rejected: %s", client_id, exc)
            raise InvalidClientError from exc
        claims = token.claims
        now = utcnow()
        expires_at = from_epoch(int(claims["exp"]))
        if (expires_at - now).total_seconds() > _ASSERTION_MAX_LIFETIME_SECONDS:
            logger.info("oidc: client %r assertion lives too long", client_id)
            raise InvalidClientError
        jti = str(claims["jti"])
        fresh = await self._repo.create_token_once(
            TokenRecordSchema(
                signature=token_digest(f"assertion:{client_id}:{jti}", self._secret),
                kind=TokenKind.CLIENT_ASSERTION,
                grant_id=str(uuid.uuid4()),
                client_id=client.client_id,
                issued_at=now,
                expires_at=expires_at,
            )
        )
        if not fresh:
            logger.warning("oidc: client %r replayed an assertion (jti)", client_id)
            raise InvalidClientError
        return client

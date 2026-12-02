"""Token endpoint (authorization_code / refresh_token / client_credentials), userinfo,
introspection (RFC 7662) and revocation (RFC 7009).
"""

from __future__ import annotations

import base64
import hashlib
import logging
import uuid
from datetime import datetime
from typing import Any

from joserfc import jwt

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.schemas.oidc import (
    IntrospectionSchema,
    IssuedTokensSchema,
    TokenKind,
    TokenRecordSchema,
)
from app.domain.oidc.services.authorize_service import epoch
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.oidc.services.errors import (
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTokenError,
    UnauthorizedClientError,
    UnsupportedGrantTypeError,
)
from app.domain.oidc.services.keys import KeyManager
from app.domain.user.schemas.user import UserDetailsSchema
from app.domain.user.services.user_service import UserService
from app.infrastructure.clock import utcnow
from app.infrastructure.config import OIDCClientConfig, OIDCConfig
from app.infrastructure.crypto import (
    b64url,
    constant_time_equals,
    random_token,
    token_digest,
)

logger = logging.getLogger(__name__)

ACCESS_PREFIX = "authelia_at_"
REFRESH_PREFIX = "authelia_rt_"
_USER_ONLY_SCOPES = {"openid", "offline_access", "profile", "email", "groups"}


def build_claims(scopes: list[str], user: UserDetailsSchema) -> dict[str, Any]:
    """Standard claims released for the granted scopes."""
    claims: dict[str, Any] = {}
    if "profile" in scopes:
        claims["name"] = user.display_name
        claims["preferred_username"] = user.username
    if "email" in scopes and user.emails:
        claims["email"] = user.emails[0]
        claims["email_verified"] = True
        if len(user.emails) > 1:
            claims["alt_emails"] = user.emails[1:]
    if "groups" in scopes:
        claims["groups"] = list(user.groups)
    return claims


def _verify_pkce(verifier: str | None, challenge: str, method: str) -> bool:
    if not verifier:
        return False
    if method == "S256":
        computed = b64url(hashlib.sha256(verifier.encode()).digest())
        return constant_time_equals(computed, challenge)
    return constant_time_equals(verifier, challenge)


class TokenService:
    def __init__(
        self,
        repo: OIDCRepository,
        registry: ClientRegistry,
        keys: KeyManager,
        users: UserService,
        config: OIDCConfig,
        *,
        issuer: str,
        hmac_secret: str,
    ) -> None:
        self._repo = repo
        self._registry = registry
        self._keys = keys
        self._users = users
        self._config = config
        self._issuer = issuer.rstrip("/")
        self._secret = hmac_secret

    def _digest(self, token: str) -> str:
        return token_digest(token, self._secret)

    # ---- token endpoint --------------------------------------------------------------

    async def exchange(
        self, form: dict[str, str], authorization: str | None
    ) -> IssuedTokensSchema:
        client = self._registry.authenticate(
            authorization, form.get("client_id"), form.get("client_secret")
        )
        grant_type = form.get("grant_type", "")
        if grant_type not in (
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ):
            raise UnsupportedGrantTypeError
        if grant_type not in client.grant_types:
            raise UnauthorizedClientError
        match grant_type:
            case "authorization_code":
                return await self._authorization_code(client, form)
            case "refresh_token":
                return await self._refresh(client, form)
            case _:
                return await self._client_credentials(client, form)

    async def _authorization_code(
        self, client: OIDCClientConfig, form: dict[str, str]
    ) -> IssuedTokensSchema:
        code = form.get("code")
        if not code:
            raise InvalidRequestError("Missing code.")
        now = utcnow()
        signature = self._digest(code)
        record = await self._repo.get_token(signature)
        if record is None or record.kind is not TokenKind.CODE:
            raise InvalidGrantError
        if record.client_id != client.client_id:
            raise InvalidGrantError("The code was issued to another client.")
        if record.used_at is not None or record.revoked_at is not None:
            # RFC 6749 §4.1.2: a replayed code revokes everything issued from it.
            revoked = await self._repo.revoke_grant(record.grant_id, now)
            logger.warning(
                "oidc: authorization code reuse for client %s; revoked %d token(s)",
                client.client_id,
                revoked,
            )
            raise InvalidGrantError("The authorization code has already been used.")
        if record.expires_at <= now:
            raise InvalidGrantError("The authorization code has expired.")
        if form.get("redirect_uri", "") != record.extra.get("redirect_uri"):
            raise InvalidGrantError(
                "redirect_uri does not match the authorization request."
            )
        challenge = record.extra.get("code_challenge")
        if challenge:
            method = record.extra.get("code_challenge_method") or "plain"
            if not _verify_pkce(form.get("code_verifier"), challenge, method):
                raise InvalidGrantError("PKCE verification failed.")
        elif form.get("code_verifier"):
            raise InvalidGrantError("code_verifier sent without a code_challenge.")
        if not await self._repo.mark_used(signature, now):
            await self._repo.revoke_grant(record.grant_id, now)
            raise InvalidGrantError("The authorization code has already been used.")
        user = await self._users.get_details(record.username)
        if user is None:
            raise InvalidGrantError("The user no longer exists.")
        return await self._issue(client, record, record.scopes, user, now)

    async def _refresh(
        self, client: OIDCClientConfig, form: dict[str, str]
    ) -> IssuedTokensSchema:
        token = form.get("refresh_token")
        if not token:
            raise InvalidRequestError("Missing refresh_token.")
        now = utcnow()
        signature = self._digest(token)
        record = await self._repo.get_token(signature)
        if record is None or record.kind is not TokenKind.REFRESH:
            raise InvalidGrantError
        if record.client_id != client.client_id:
            raise InvalidGrantError("The refresh token was issued to another client.")
        if record.used_at is not None or record.revoked_at is not None:
            # Rotation: an old refresh token presented again means it leaked.
            await self._repo.revoke_grant(record.grant_id, now)
            logger.warning("oidc: refresh token reuse for client %s", client.client_id)
            raise InvalidGrantError("The refresh token has been used or revoked.")
        if record.expires_at <= now:
            raise InvalidGrantError("The refresh token has expired.")
        requested = form.get("scope", "").split()
        if any(s not in record.scopes for s in requested):
            raise InvalidScopeError("Cannot widen the scope on refresh.")
        if not await self._repo.mark_used(signature, now):
            await self._repo.revoke_grant(record.grant_id, now)
            raise InvalidGrantError("The refresh token has been used or revoked.")
        user = await self._users.get_details(record.username)
        if user is None:
            await self._repo.revoke_grant(record.grant_id, now)
            raise InvalidGrantError("The user no longer exists.")
        extra = {**record.extra, "nonce": None}
        source = record.model_copy(update={"extra": extra})
        return await self._issue(client, source, requested or record.scopes, user, now)

    async def _client_credentials(
        self, client: OIDCClientConfig, form: dict[str, str]
    ) -> IssuedTokensSchema:
        if client.public:
            raise UnauthorizedClientError
        scopes = form.get("scope", "").split()
        if any(s in _USER_ONLY_SCOPES or s not in client.scopes for s in scopes):
            raise InvalidScopeError
        audience = form.get("audience", "").split()
        if any(a not in client.audience for a in audience):
            raise InvalidRequestError(
                "Requested audience is not allowed for this client."
            )
        now = utcnow()
        access = ACCESS_PREFIX + random_token(32)
        lifespan = self._config.lifespans.access_token
        await self._repo.create_token(
            TokenRecordSchema(
                signature=self._digest(access),
                kind=TokenKind.ACCESS,
                grant_id=str(uuid.uuid4()),
                client_id=client.client_id,
                subject=client.client_id,
                scopes=scopes,
                audience=audience,
                extra={"client_credentials": True},
                issued_at=now,
                expires_at=now + lifespan,
            )
        )
        return IssuedTokensSchema(
            access_token=access,
            expires_in=int(lifespan.total_seconds()),
            scope=" ".join(scopes),
        )

    async def _issue(
        self,
        client: OIDCClientConfig,
        source: TokenRecordSchema,
        scopes: list[str],
        user: UserDetailsSchema,
        now: datetime,
    ) -> IssuedTokensSchema:
        lifespans = self._config.lifespans
        access = ACCESS_PREFIX + random_token(32)
        common = {
            "grant_id": source.grant_id,
            "client_id": client.client_id,
            "username": source.username,
            "subject": source.subject,
            "audience": source.audience,
            "issued_at": now,
        }
        await self._repo.create_token(
            TokenRecordSchema(
                signature=self._digest(access),
                kind=TokenKind.ACCESS,
                scopes=scopes,
                extra={
                    "auth_time": source.extra.get("auth_time"),
                    "amr": source.extra.get("amr"),
                },
                expires_at=now + lifespans.access_token,
                **common,
            )
        )
        refresh = None
        if "offline_access" in source.scopes and "refresh_token" in client.grant_types:
            refresh = REFRESH_PREFIX + random_token(32)
            await self._repo.create_token(
                TokenRecordSchema(
                    signature=self._digest(refresh),
                    kind=TokenKind.REFRESH,
                    # Refresh tokens keep the full original grant (narrowing is per call).
                    scopes=source.scopes,
                    extra={k: v for k, v in source.extra.items() if k != "nonce"},
                    expires_at=now + lifespans.refresh_token,
                    **common,
                )
            )
        id_token = None
        if "openid" in scopes:
            id_token = self._id_token(client, source, scopes, user, access, now)
        return IssuedTokensSchema(
            access_token=access,
            expires_in=int(lifespans.access_token.total_seconds()),
            scope=" ".join(scopes),
            refresh_token=refresh,
            id_token=id_token,
        )

    def _id_token(
        self,
        client: OIDCClientConfig,
        source: TokenRecordSchema,
        scopes: list[str],
        user: UserDetailsSchema,
        access_token: str,
        now: datetime,
    ) -> str:
        alg, key = self._keys.signing_key("RS256")
        digest = hashlib.sha256(access_token.encode()).digest()
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "sub": source.subject,
            "aud": [client.client_id, *source.audience],
            "azp": client.client_id,
            "iat": epoch(now),
            "exp": epoch(now + self._config.lifespans.id_token),
            "jti": str(uuid.uuid4()),
            "at_hash": base64.urlsafe_b64encode(digest[:16]).rstrip(b"=").decode(),
        }
        if source.extra.get("auth_time"):
            claims["auth_time"] = source.extra["auth_time"]
        if source.extra.get("amr"):
            claims["amr"] = source.extra["amr"]
        if source.extra.get("nonce"):
            claims["nonce"] = source.extra["nonce"]
        claims.update(build_claims(scopes, user))
        header = {"alg": alg, "kid": key.kid, "typ": "JWT"}
        return jwt.encode(header, claims, key, algorithms=[alg])

    # ---- userinfo --------------------------------------------------------------------

    async def userinfo(self, access_token: str | None) -> dict[str, Any]:
        if not access_token:
            raise InvalidTokenError("Missing access token.")
        record = await self._repo.get_token(self._digest(access_token))
        now = utcnow()
        if (
            record is None
            or record.kind is not TokenKind.ACCESS
            or not record.active(now)
        ):
            raise InvalidTokenError
        if not record.username or "openid" not in record.scopes:
            raise InvalidTokenError("The access token was not issued for userinfo.")
        user = await self._users.get_details(record.username)
        if user is None:
            raise InvalidTokenError("The user no longer exists.")
        return {"sub": record.subject, **build_claims(record.scopes, user)}

    # ---- introspection / revocation --------------------------------------------------

    async def introspect(
        self, form: dict[str, str], authorization: str | None
    ) -> IntrospectionSchema:
        caller = self._registry.authenticate(
            authorization, form.get("client_id"), form.get("client_secret")
        )
        token = form.get("token")
        if not token:
            raise InvalidRequestError("Missing token.")
        record = await self._repo.get_token(self._digest(token))
        now = utcnow()
        if (
            record is None
            or record.kind is TokenKind.CODE
            or not record.active(now)
            or (
                caller.client_id != record.client_id
                and caller.client_id not in record.audience
            )
        ):
            return IntrospectionSchema(active=False)
        return IntrospectionSchema(
            active=True,
            scope=" ".join(record.scopes),
            client_id=record.client_id,
            sub=record.subject or None,
            username=record.username or None,
            exp=epoch(record.expires_at),
            iat=epoch(record.issued_at),
            aud=record.audience or None,
            token_type="Bearer" if record.kind is TokenKind.ACCESS else "refresh_token",
        )

    async def revoke(self, form: dict[str, str], authorization: str | None) -> None:
        caller = self._registry.authenticate(
            authorization, form.get("client_id"), form.get("client_secret")
        )
        token = form.get("token")
        if not token:
            raise InvalidRequestError("Missing token.")
        record = await self._repo.get_token(self._digest(token))
        if record is None or record.kind is TokenKind.CODE:
            return  # RFC 7009 §2.2: unknown tokens are not an error
        if record.client_id != caller.client_id:
            logger.info(
                "oidc: client %s tried to revoke another client's token",
                caller.client_id,
            )
            return
        now = utcnow()
        if record.kind is TokenKind.REFRESH:
            await self._repo.revoke_grant(record.grant_id, now)
        else:
            await self._repo.revoke_token(record.signature, now)

"""Authorization endpoint logic: request validation, authentication level, consent and
authorization code issuance (OAuth 2.0 authorization code grant + PKCE, OIDC Core),
pushed authorization requests (RFC 9126) and response modes (query, fragment,
form_post).
"""

from __future__ import annotations

import hmac
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.schemas.oidc import (
    AuthenticatedUserSchema,
    AuthorizationRequestSchema,
    AuthorizationResponseSchema,
    AuthorizeOutcomeKind,
    AuthorizeOutcomeSchema,
    ConsentPreconfigurationSchema,
    ConsentSessionSchema,
    ConsentViewSchema,
    PushedRequestSchema,
    TokenKind,
    TokenRecordSchema,
)
from app.domain.oidc.services.clients import ClientRegistry
from app.domain.oidc.services.errors import (
    AccessDeniedError,
    ConsentRequiredError,
    InvalidRequestError,
    InvalidRequestURIError,
    InvalidScopeError,
    LoginRequiredError,
    OAuth2Error,
    UnauthorizedClientError,
    UnsupportedResponseTypeError,
)
from app.infrastructure.clock import utcnow
from app.infrastructure.config import OIDCClientConfig, OIDCConfig, ResponseMode
from app.infrastructure.crypto import random_token, token_digest
from app.infrastructure.exceptions import ForbiddenError, NotFoundError
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)

AUTHORIZATION_PATH = "/api/oidc/authorization"
CODE_PREFIX = "authelia_ac_"
CONSENT_LIFESPAN = timedelta(minutes=10)
_PKCE_VERIFIER = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PROMPTS = {"none", "login", "consent", "select_account"}
_RESPONSE_MODES: set[str] = {"query", "fragment", "form_post"}
PAR_PREFIX = "urn:ietf:params:oauth:request_uri:"
# Client authentication parameters are not part of a pushed authorization request.
_CLIENT_AUTH_PARAMS = {"client_secret", "client_assertion", "client_assertion_type"}
# Internal resume parameters honoured on top of a pushed request.
_RESUME_PARAMS = ("auth_after", "consent_id")


def epoch(value: datetime) -> int:
    return int(value.replace(tzinfo=UTC).timestamp())


def from_epoch(value: int) -> datetime:
    return datetime.fromtimestamp(value, UTC).replace(tzinfo=None)


def append_query(url: str, params: dict[str, str]) -> str:
    parts = urlsplit(url)
    query = "&".join(q for q in (parts.query, urlencode(params)) if q)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


class ConsentNotFoundError(NotFoundError):
    default_message = N_("The consent request does not exist or has expired.")


class ConsentForbiddenError(ForbiddenError):
    default_message = N_("This consent request belongs to another user.")


class AuthorizeService:
    def __init__(
        self,
        repo: OIDCRepository,
        registry: ClientRegistry,
        config: OIDCConfig,
        *,
        issuer: str,
        hmac_secret: str,
    ) -> None:
        self._repo = repo
        self._registry = registry
        self._config = config
        self._issuer = issuer.rstrip("/")
        self._secret = hmac_secret

    # ---- request validation ----------------------------------------------------------

    async def parse(self, params: dict[str, str]) -> AuthorizationRequestSchema:
        """Validate an authorization request (plain or by ``request_uri``).

        Errors raised before the client and redirect URI are known carry
        ``redirectable=False`` and must be shown to the user; later errors carry the
        ``response`` to send to the client.
        """
        client = self._registry.get(params.get("client_id"))
        if client is None:
            raise InvalidRequestError("Unknown client_id.", redirectable=False)
        request_uri = params.get("request_uri")
        if not request_uri:
            resume = {k: v for k, v in params.items() if k != "consent_id"}
            return self._validate(client, params, resume)
        pushed_params, pushed = await self._load_pushed(client, request_uri)
        overrides = {k: params[k] for k in _RESUME_PARAMS if params.get(k)}
        resume = {"client_id": client.client_id, "request_uri": request_uri}
        if "auth_after" in overrides:
            resume["auth_after"] = overrides["auth_after"]
        return self._validate(
            client, {**pushed_params, **overrides}, resume, pushed_request=pushed
        )

    def _validate(
        self,
        client: OIDCClientConfig,
        params: dict[str, str],
        resume: dict[str, str],
        *,
        pushed_request: str | None = None,
        pushing: bool = False,
    ) -> AuthorizationRequestSchema:
        redirect_uri = params.get("redirect_uri") or ""
        if not redirect_uri and len(client.redirect_uris) == 1:
            redirect_uri = client.redirect_uris[0]
        if redirect_uri not in client.redirect_uris:
            raise InvalidRequestError(
                "The redirect_uri is not registered for this client.",
                redirectable=False,
            )
        mode = params.get("response_mode") or "query"
        if mode not in _RESPONSE_MODES or mode not in client.response_modes:
            mode = "query"  # errors about the mode itself go back by query
        try:
            return self._validate_parameters(
                client,
                params,
                resume,
                redirect_uri=redirect_uri,
                pushed_request=pushed_request,
                pushing=pushing,
            )
        except OAuth2Error as exc:
            exc.response = self.error_response(
                redirect_uri, exc, params.get("state"), mode
            )
            raise

    def _validate_parameters(
        self,
        client: OIDCClientConfig,
        params: dict[str, str],
        resume: dict[str, str],
        *,
        redirect_uri: str,
        pushed_request: str | None,
        pushing: bool,
    ) -> AuthorizationRequestSchema:
        if "authorization_code" not in client.grant_types:
            raise UnauthorizedClientError
        response_type = params.get("response_type", "")
        if response_type != "code" or response_type not in client.response_types:
            raise UnsupportedResponseTypeError
        response_mode = params.get("response_mode") or "query"
        if response_mode not in _RESPONSE_MODES:
            raise InvalidRequestError("Unsupported response_mode.")
        if response_mode not in client.response_modes:
            raise InvalidRequestError(
                f"response_mode={response_mode} is not allowed for this client."
            )
        if params.get("request"):
            raise InvalidRequestError("Request objects are not supported.")
        if pushing and params.get("request_uri"):
            raise InvalidRequestError("A pushed request cannot contain request_uri.")
        if (
            pushed_request is None
            and not pushing
            and (
                self._config.pushed_authorizations.enforce
                or client.require_pushed_authorization_requests
            )
        ):
            raise InvalidRequestError(
                "This client must use a pushed authorization request (PAR)."
            )

        scopes = params.get("scope", "").split()
        unknown = [s for s in scopes if s not in client.scopes]
        if unknown:
            raise InvalidScopeError(f"Scope(s) not allowed: {' '.join(unknown)}.")
        audience = params.get("audience", "").split()
        if any(a not in client.audience for a in audience):
            raise InvalidRequestError(
                "Requested audience is not allowed for this client."
            )

        challenge, method = self._validate_pkce(client, params)

        prompt = params.get("prompt", "").split()
        if any(p not in _PROMPTS for p in prompt):
            raise InvalidRequestError("Unsupported prompt value.")
        if "none" in prompt and len(prompt) > 1:
            raise InvalidRequestError(
                "prompt=none cannot be combined with other values."
            )

        return AuthorizationRequestSchema(
            client_id=client.client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            response_mode=response_mode,
            scopes=scopes,
            audience=audience,
            state=params.get("state"),
            nonce=params.get("nonce"),
            code_challenge=challenge,
            code_challenge_method=method,
            prompt=prompt,
            max_age=self._int_param(params, "max_age"),
            auth_after=self._verified_auth_after(client.client_id, params),
            consent_id=params.get("consent_id"),
            params=resume,
            pushed_request=pushed_request,
        )

    @staticmethod
    def _int_param(params: dict[str, str], name: str) -> int | None:
        raw = params.get(name)
        if raw in (None, ""):
            return None
        try:
            value = int(raw)
        except ValueError as exc:
            raise InvalidRequestError(f"{name} must be an integer.") from exc
        if value < 0:
            raise InvalidRequestError(f"{name} must not be negative.")
        return value

    # ``auth_after`` marks "the user was sent to log in again at this time". It is signed:
    # an unsigned value could be set to 0 to skip prompt=login / max_age.

    def _auth_after_signature(self, client_id: str, value: int) -> str:
        return token_digest(f"auth_after:{client_id}:{value}", self._secret)[:32]

    def _signed_auth_after(self, client_id: str, value: int) -> str:
        return f"{value}.{self._auth_after_signature(client_id, value)}"

    def _verified_auth_after(
        self, client_id: str, params: dict[str, str]
    ) -> int | None:
        raw = params.get("auth_after") or ""
        value, _, signature = raw.partition(".")
        if not value.isdigit() or not hmac.compare_digest(
            signature, self._auth_after_signature(client_id, int(value))
        ):
            if raw:
                logger.info("oidc: ignoring an unsigned or altered auth_after")
            return None
        return int(value)

    def _validate_pkce(
        self, client: OIDCClientConfig, params: dict[str, str]
    ) -> tuple[str | None, str | None]:
        challenge = params.get("code_challenge") or None
        method = params.get("code_challenge_method") or None
        enforce = self._config.enforce_pkce
        required = (
            client.require_pkce
            or enforce == "always"
            or (enforce == "public_clients_only" and client.public)
            or bool(client.pkce_challenge_method)
        )
        if challenge is None:
            if method is not None:
                raise InvalidRequestError(
                    "code_challenge_method without code_challenge."
                )
            if required:
                raise InvalidRequestError(
                    "PKCE (code_challenge) is required for this client."
                )
            return None, None
        method = method or "plain"
        if method not in ("S256", "plain"):
            raise InvalidRequestError("Unsupported code_challenge_method.")
        if method == "plain" and not self._config.enable_pkce_plain_challenge:
            raise InvalidRequestError("The plain PKCE challenge method is not allowed.")
        if client.pkce_challenge_method and method != client.pkce_challenge_method:
            raise InvalidRequestError(
                f"This client must use code_challenge_method={client.pkce_challenge_method}."
            )
        if not _PKCE_VERIFIER.match(challenge):
            raise InvalidRequestError("Malformed code_challenge.")
        return challenge, method

    # ---- pushed authorization requests (RFC 9126) ------------------------------------

    async def push(
        self, client: OIDCClientConfig, params: dict[str, str]
    ) -> PushedRequestSchema:
        """Store a validated authorization request; the client then sends request_uri."""
        params = {k: v for k, v in params.items() if k not in _CLIENT_AUTH_PARAMS}
        if params.get("client_id") not in (None, "", client.client_id):
            raise InvalidRequestError("client_id does not match the client.")
        params["client_id"] = client.client_id
        self._validate(client, params, params, pushing=True)
        request_uri = PAR_PREFIX + random_token(32)
        now = utcnow()
        lifespan = self._config.pushed_authorizations.context_lifespan
        await self._repo.create_token(
            TokenRecordSchema(
                signature=token_digest(request_uri, self._secret),
                kind=TokenKind.PUSHED_REQUEST,
                grant_id=str(uuid.uuid4()),
                client_id=client.client_id,
                extra={"params": params},
                issued_at=now,
                expires_at=now + lifespan,
            )
        )
        return PushedRequestSchema(
            request_uri=request_uri, expires_in=int(lifespan.total_seconds())
        )

    async def _load_pushed(
        self, client: OIDCClientConfig, request_uri: str
    ) -> tuple[dict[str, str], str]:
        if not request_uri.startswith(PAR_PREFIX):
            raise InvalidRequestURIError(redirectable=False)
        signature = token_digest(request_uri, self._secret)
        record = await self._repo.get_token(signature)
        if (
            record is None
            or record.kind is not TokenKind.PUSHED_REQUEST
            or record.client_id != client.client_id
            or not record.active(utcnow())
        ):
            raise InvalidRequestURIError(redirectable=False)
        return dict(record.extra.get("params") or {}), signature

    # ---- responses -------------------------------------------------------------------

    def authorization_url(self, params: dict[str, str]) -> str:
        return f"{self._issuer}{AUTHORIZATION_PATH}?{urlencode(params)}"

    def error_response(
        self,
        request_or_uri: AuthorizationRequestSchema | str,
        error: OAuth2Error,
        state: str | None = None,
        mode: ResponseMode | str = "query",
    ) -> AuthorizationResponseSchema:
        if isinstance(request_or_uri, AuthorizationRequestSchema):
            redirect_uri = request_or_uri.redirect_uri
            state, mode = request_or_uri.state, request_or_uri.response_mode
        else:
            redirect_uri = request_or_uri
        params = {"error": error.error, "error_description": error.description}
        if state:
            params["state"] = state
        params["iss"] = self._issuer
        return AuthorizationResponseSchema(
            redirect_uri=redirect_uri, params=params, mode=mode
        )

    async def authorize(
        self, request: AuthorizationRequestSchema, user: AuthenticatedUserSchema | None
    ) -> AuthorizeOutcomeSchema:
        client = self._registry.get(request.client_id)
        assert client is not None  # validated by parse()
        now = utcnow()
        required = 2 if client.authorization_policy == "two_factor" else 1
        if user is None or user.level < required:
            if "none" in request.prompt:
                raise LoginRequiredError
            return AuthorizeOutcomeSchema(
                kind=AuthorizeOutcomeKind.LOGIN,
                url=self.authorization_url(request.params),
            )

        if self._needs_reauthentication(request, user, now):
            if "none" in request.prompt:
                raise LoginRequiredError("A fresh authentication is required.")
            params = {k: v for k, v in request.params.items() if k != "max_age"}
            prompt = [p for p in request.prompt if p != "login"]
            if prompt:
                params["prompt"] = " ".join(prompt)
            else:
                params.pop("prompt", None)
            params["auth_after"] = self._signed_auth_after(client.client_id, epoch(now))
            return AuthorizeOutcomeSchema(
                kind=AuthorizeOutcomeKind.LOGIN,
                url=self.authorization_url(params),
                force_reauthentication=True,
            )

        granted = await self._resolve_consent(request, client, user, now)
        if isinstance(granted, AuthorizeOutcomeSchema):
            return granted
        scopes, audience = granted
        return AuthorizeOutcomeSchema(
            kind=AuthorizeOutcomeKind.REDIRECT,
            response=await self._issue_code(request, user, scopes, audience, now),
        )

    @staticmethod
    def _needs_reauthentication(
        request: AuthorizationRequestSchema,
        user: AuthenticatedUserSchema,
        now: datetime,
    ) -> bool:
        logged_in_at = user.first_factor_at
        if logged_in_at is None:
            return True
        if request.auth_after is not None and request.auth_after <= epoch(now) + 60:
            # Resuming after a forced re-login: the login must be newer than the marker.
            return epoch(logged_in_at) < request.auth_after
        if "login" in request.prompt:
            return True
        if request.max_age is not None:
            return (now - logged_in_at).total_seconds() > request.max_age
        return False

    async def _resolve_consent(
        self,
        request: AuthorizationRequestSchema,
        client: OIDCClientConfig,
        user: AuthenticatedUserSchema,
        now: datetime,
    ) -> tuple[list[str], list[str]] | AuthorizeOutcomeSchema:
        if request.consent_id:
            consent = await self._repo.get_consent(request.consent_id)
            if (
                consent is None
                or consent.username != user.username
                or consent.client_id != client.client_id
                or consent.expires_at <= now
                or consent.responded_at is None
            ):
                raise AccessDeniedError("The consent is invalid or has expired.")
            if not consent.granted:
                raise AccessDeniedError
            if not await self._repo.use_consent(consent.challenge_id, now):
                raise AccessDeniedError("The consent has already been used.")
            return consent.granted_scopes, consent.granted_audience

        mode = client.consent_mode
        if mode == "implicit":
            return request.scopes, request.audience
        if mode == "pre-configured" and "consent" not in request.prompt:
            for pre in await self._repo.active_preconfigurations(
                user.username, client.client_id, now
            ):
                if set(request.scopes) <= set(pre.scopes) and set(
                    request.audience
                ) <= set(pre.audience):
                    return request.scopes, request.audience
        if "none" in request.prompt:
            raise ConsentRequiredError
        challenge_id = str(uuid.uuid4())
        await self._repo.create_consent(
            ConsentSessionSchema(
                challenge_id=challenge_id,
                client_id=client.client_id,
                username=user.username,
                requested_scopes=request.scopes,
                requested_audience=request.audience,
                form_data=request.params,
                created_at=now,
                expires_at=now + CONSENT_LIFESPAN,
            )
        )
        return AuthorizeOutcomeSchema(
            kind=AuthorizeOutcomeKind.CONSENT, consent_id=challenge_id
        )

    async def _issue_code(
        self,
        request: AuthorizationRequestSchema,
        user: AuthenticatedUserSchema,
        scopes: list[str],
        audience: list[str],
        now: datetime,
    ) -> AuthorizationResponseSchema:
        if request.pushed_request is not None and not await self._repo.mark_used(
            request.pushed_request, now
        ):
            raise InvalidRequestURIError("The request_uri has already been used.")
        code = CODE_PREFIX + random_token(32)
        subject = await self._repo.get_or_create_subject(user.username)
        auth_time = user.auth_time or user.first_factor_at or now
        await self._repo.create_token(
            TokenRecordSchema(
                signature=token_digest(code, self._secret),
                kind=TokenKind.CODE,
                grant_id=str(uuid.uuid4()),
                client_id=request.client_id,
                username=user.username,
                subject=subject,
                scopes=scopes,
                audience=audience,
                extra={
                    "redirect_uri": request.redirect_uri,
                    "nonce": request.nonce,
                    "code_challenge": request.code_challenge,
                    "code_challenge_method": request.code_challenge_method,
                    "auth_time": epoch(auth_time),
                    "amr": user.amr,
                },
                issued_at=now,
                expires_at=now + self._config.lifespans.authorize_code,
            )
        )
        params = {"code": code}
        if request.state:
            params["state"] = request.state
        params["iss"] = self._issuer
        return AuthorizationResponseSchema(
            redirect_uri=request.redirect_uri, params=params, mode=request.response_mode
        )

    # ---- consent page ----------------------------------------------------------------

    async def _pending_consent(
        self, challenge_id: str, username: str
    ) -> ConsentSessionSchema:
        consent = await self._repo.get_consent(challenge_id)
        if consent is None or consent.expires_at <= utcnow() or consent.responded_at:
            raise ConsentNotFoundError
        if consent.username != username:
            raise ConsentForbiddenError
        return consent

    async def consent_view(self, challenge_id: str, username: str) -> ConsentViewSchema:
        consent = await self._pending_consent(challenge_id, username)
        client = self._registry.get(consent.client_id)
        if client is None:
            raise ConsentNotFoundError
        duration = client.pre_configured_consent_duration
        return ConsentViewSchema(
            challenge_id=consent.challenge_id,
            client_id=client.client_id,
            client_name=client.client_name or client.client_id,
            scopes=consent.requested_scopes,
            audience=consent.requested_audience,
            can_remember=client.consent_mode == "pre-configured",
            remember_for_seconds=int(duration.total_seconds()) if duration else 0,
        )

    async def respond_consent(
        self, challenge_id: str, username: str, *, accept: bool, remember: bool
    ) -> AuthorizationResponseSchema:
        """Record the user's decision; returns where the browser goes next."""
        consent = await self._pending_consent(challenge_id, username)
        client = self._registry.get(consent.client_id)
        if client is None:
            raise ConsentNotFoundError
        now = utcnow()
        if not await self._repo.respond_consent(
            challenge_id,
            granted=accept,
            scopes=consent.requested_scopes if accept else [],
            audience=consent.requested_audience if accept else [],
            now=now,
        ):
            raise ConsentNotFoundError
        if not accept:
            return await self._denied_response(client, consent.form_data)
        duration = client.pre_configured_consent_duration
        if remember and client.consent_mode == "pre-configured" and duration:
            await self._repo.create_preconfiguration(
                ConsentPreconfigurationSchema(
                    username=username,
                    client_id=client.client_id,
                    scopes=consent.requested_scopes,
                    audience=consent.requested_audience,
                    created_at=now,
                    expires_at=now + duration,
                )
            )
        return AuthorizationResponseSchema(
            redirect_uri=self.authorization_url(
                {**consent.form_data, "consent_id": challenge_id}
            )
        )

    async def _denied_response(
        self, client: OIDCClientConfig, form_data: dict[str, Any]
    ) -> AuthorizationResponseSchema:
        """access_denied for the original request (re-parsed: it may be a pushed one)."""
        try:
            request = await self.parse({k: str(v) for k, v in form_data.items()})
        except OAuth2Error:
            redirect_uri = str(form_data.get("redirect_uri") or "")
            if redirect_uri not in client.redirect_uris:
                redirect_uri = client.redirect_uris[0]
            return self.error_response(
                redirect_uri, AccessDeniedError(), form_data.get("state")
            )
        return self.error_response(request, AccessDeniedError())

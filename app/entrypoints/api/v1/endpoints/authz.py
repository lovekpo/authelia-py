"""Reverse-proxy authorization endpoints.

* ``/authz/forward-auth`` — Traefik / Caddy / Skipper (``X-Forwarded-{Proto,Host,URI,Method}``)
* ``/authz/auth-request`` — NGINX ``auth_request`` (``X-Original-URL``, ``X-Original-Method``)
* ``/authz/ext-authz/{path}`` — Envoy ext_authz (``Host`` + forwarded path)

200 → allowed (with ``Remote-User``/``Remote-Groups``/``Remote-Name``/``Remote-Email``),
401/302/303 → authenticate at the portal, 403 → denied by the rules.

How a request is authenticated is configured per implementation with
``server.endpoints.authz.<implementation>.authn_strategies`` (default: the
``Authorization`` header with the Basic scheme, then the session cookie). Header
strategies accept ``Basic`` credentials (one factor) and/or ``Bearer`` OIDC access
tokens granted the ``authelia.bearer.authz`` scope; a header strategy answers with its
own challenge (401 / 407) instead of a portal redirect.
"""

from __future__ import annotations

import base64
import binascii
import logging
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response

from app.domain.authorization.schemas.authorization import AccessTargetSchema
from app.domain.authorization.services.authz_service import (
    AuthzIdentitySchema,
    AuthzOutcome,
)
from app.domain.oidc.services.bearer_authz_service import is_access_token
from app.domain.oidc.services.errors import InvalidTokenError
from app.domain.session.schemas.session import AuthenticationLevel
from app.entrypoints.api.dependencies import (
    AuthzServiceDep,
    BearerAuthzServiceDep,
    CookieResolverDep,
    CredentialServiceDep,
    RequestContext,
    SessionServiceFactoryDep,
    UserServiceDep,
    client_ip,
    load_active_session,
)
from app.entrypoints.api.session_cookie import portal_login_url
from app.infrastructure.config import (
    AuthnStrategyConfig,
    AuthnStrategyName,
    AuthzImplementation,
    settings,
)
from app.infrastructure.exceptions import AuthenticationFailedError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/authz", tags=["authz"])

_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
_BASIC_CHALLENGE = 'Basic realm="Authorization Required"'


class InvalidTargetError(Exception):
    pass


def _split_host(host: str) -> tuple[str, int | None]:
    """``host[:port]`` (IPv6 in brackets) → (lower-case hostname, port or None)."""
    parts = urlsplit(f"//{host.strip()}")
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError(f"invalid host {host!r}") from exc
    if not parts.hostname:
        raise InvalidTargetError(f"invalid host {host!r}")
    return parts.hostname.lower(), port


def _target_forward_auth(request: Request) -> AccessTargetSchema:
    headers = request.headers
    host = headers.get("x-forwarded-host")
    if not host:
        raise InvalidTargetError("missing X-Forwarded-Host")
    domain, port = _split_host(host)
    return AccessTargetSchema(
        scheme=(headers.get("x-forwarded-proto") or "https").lower(),
        domain=domain,
        port=port,
        path=headers.get("x-forwarded-uri") or "/",
        method=(headers.get("x-forwarded-method") or request.method).upper(),
        remote_ip=client_ip(request),
    )


def _target_auth_request(request: Request) -> AccessTargetSchema:
    url = request.headers.get("x-original-url")
    if not url:
        raise InvalidTargetError("missing X-Original-URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise InvalidTargetError("invalid X-Original-URL")
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetError("invalid X-Original-URL") from exc
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    method = request.headers.get("x-original-method") or request.headers.get(
        "x-forwarded-method"
    )
    return AccessTargetSchema(
        scheme=parts.scheme,
        domain=parts.hostname.lower(),
        port=port,
        path=path,
        method=(method or "GET").upper(),
        remote_ip=client_ip(request),
    )


def _target_ext_authz(request: Request, path: str) -> AccessTargetSchema:
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if not host:
        raise InvalidTargetError("missing Host")
    query = request.url.query
    domain, port = _split_host(host)
    return AccessTargetSchema(
        scheme=(request.headers.get("x-forwarded-proto") or "https").lower(),
        domain=domain,
        port=port,
        path="/" + path + (f"?{query}" if query else ""),
        method=(request.headers.get("x-forwarded-method") or request.method).upper(),
        remote_ip=client_ip(request),
    )


def _parse_basic(credentials: str) -> tuple[str, str] | None:
    try:
        decoded = base64.b64decode(credentials.strip(), validate=True).decode()
    except binascii.Error, UnicodeDecodeError:
        return None
    username, sep, password = decoded.partition(":")
    return (username, password) if sep and username else None


def _identity_headers(response: Response, identity: AuthzIdentitySchema) -> None:
    if identity.level == AuthenticationLevel.NOT_AUTHENTICATED or not identity.username:
        return
    response.headers["Remote-User"] = identity.username
    response.headers["Remote-Groups"] = ",".join(identity.groups)
    response.headers["Remote-Name"] = identity.display_name
    response.headers["Remote-Email"] = identity.emails[0] if identity.emails else ""


@dataclass(frozen=True)
class _HeaderStrategy:
    request_header: str
    challenge_header: str
    status: int


_HEADER_STRATEGIES = {
    AuthnStrategyName.HEADER_AUTHORIZATION: _HeaderStrategy(
        "authorization", "WWW-Authenticate", 401
    ),
    AuthnStrategyName.HEADER_PROXY_AUTHORIZATION: _HeaderStrategy(
        "proxy-authorization", "Proxy-Authenticate", 407
    ),
    AuthnStrategyName.HEADER_AUTH_REQUEST_PROXY_AUTHORIZATION: _HeaderStrategy(
        "proxy-authorization", "WWW-Authenticate", 401
    ),
}


class _HeaderAuthFailed(Exception):
    def __init__(self, strategy: AuthnStrategyConfig, bearer_error: str = "") -> None:
        super().__init__(strategy.name)
        self.strategy = strategy
        self.bearer_error = bearer_error


def _challenge(strategy: AuthnStrategyConfig, bearer_error: str = "") -> Response:
    spec = _HEADER_STRATEGIES[strategy.name]
    if bearer_error:
        value = f'Bearer error="invalid_token",error_description="{bearer_error}"'
    elif "basic" in strategy.schemes:
        value = _BASIC_CHALLENGE
    else:
        value = 'Bearer realm="Authorization Required"'
    return Response(status_code=spec.status, headers={spec.challenge_header: value})


@dataclass
class _Authenticators:
    credentials: CredentialServiceDep
    bearer: BearerAuthzServiceDep
    users: UserServiceDep
    context: RequestContext


async def _from_header(
    strategy: AuthnStrategyConfig,
    request: Request,
    target: AccessTargetSchema,
    auth: _Authenticators,
) -> AuthzIdentitySchema | None:
    """Authenticate from the strategy's header.

    None → this strategy does not apply (no header, or a scheme / token it does not
    handle), so the next strategy is tried. Raises ``_HeaderAuthFailed`` when it applies
    but the credentials are invalid.
    """
    value = request.headers.get(_HEADER_STRATEGIES[strategy.name].request_header)
    if not value:
        return None
    scheme, _, credentials = value.strip().partition(" ")
    scheme = scheme.lower()
    if scheme not in strategy.schemes:
        return None
    if scheme == "basic":
        parsed = _parse_basic(credentials)
        if parsed is None:
            raise _HeaderAuthFailed(strategy)
        try:
            details = await auth.credentials.verify(
                parsed[0], parsed[1], auth.context, auth_type="basic"
            )
        except AuthenticationFailedError:
            raise _HeaderAuthFailed(strategy) from None
        return AuthzIdentitySchema(
            username=details.username,
            display_name=details.display_name,
            emails=details.emails,
            groups=details.groups,
            level=AuthenticationLevel.ONE_FACTOR,
        )
    token = credentials.strip()
    # Someone else's bearer token (e.g. for the upstream app) is not ours to judge.
    if auth.bearer is None or not is_access_token(token):
        return None
    try:
        principal = await auth.bearer.authenticate(token, target.url)
    except InvalidTokenError as exc:
        logger.info("authz bearer rejected for %s: %s", target.url, exc.description)
        raise _HeaderAuthFailed(strategy, "The access token is not valid.") from None
    if principal.client_credentials:
        return AuthzIdentitySchema(
            client_id=principal.client_id, level=AuthenticationLevel.ONE_FACTOR
        )
    details = await auth.users.get_details(principal.username)
    if details is None:
        logger.warning("authz bearer: user %r no longer exists", principal.username)
        raise _HeaderAuthFailed(strategy, "The access token is not valid.")
    return AuthzIdentitySchema(
        username=details.username,
        display_name=details.display_name,
        emails=details.emails,
        groups=details.groups,
        level=AuthenticationLevel.TWO_FACTOR
        if principal.multi_factor
        else AuthenticationLevel.ONE_FACTOR,
    )


async def _authorize(
    implementation: AuthzImplementation,
    request: Request,
    target: AccessTargetSchema,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    auth: _Authenticators,
) -> Response:
    cookie = resolver.for_host(target.domain)
    if cookie is None:
        logger.warning(
            "authz: %s is not under any session cookie domain", target.domain
        )
        return Response(status_code=401)

    strategies = settings.server.endpoints.authn_strategies(implementation)
    identity = AuthzIdentitySchema()
    # The strategy that authenticated the request, else the last one tried: a header
    # strategy answers "not enough" with its challenge instead of a portal redirect.
    responder = strategies[-1]
    for strategy in strategies:
        if strategy.is_header:
            try:
                found = await _from_header(strategy, request, target, auth)
            except _HeaderAuthFailed as failed:
                return _challenge(failed.strategy, failed.bearer_error)
            if found is None:
                continue
            identity, responder = found, strategy
            break
        session = await load_active_session(
            sessions_for(cookie), auth.users, request.cookies.get(cookie.name)
        )
        if session.level > AuthenticationLevel.NOT_AUTHENTICATED:
            identity = AuthzIdentitySchema(
                username=session.username,
                display_name=session.display_name,
                emails=session.emails,
                groups=session.groups,
                level=session.level,
            )
            responder = strategy
            break

    decision = authz.decide(target, identity)
    logger.debug(
        "authz %s %s → policy=%s outcome=%s user=%s",
        target.method,
        target.url,
        decision.policy,
        decision.outcome,
        identity.username or identity.client_id or "<anonymous>",
    )
    if decision.outcome is AuthzOutcome.ALLOWED:
        response = Response(status_code=200)
        _identity_headers(response, identity)
        return response
    if decision.outcome is AuthzOutcome.FORBIDDEN:
        return Response(status_code=403)
    if responder.is_header:
        return _challenge(responder)

    location = portal_login_url(cookie, target.url, target.method)
    if implementation is AuthzImplementation.AUTH_REQUEST:
        # nginx: `auth_request_set $redirection_url $upstream_http_location;`
        return Response(status_code=401, headers={"Location": location})
    if request.headers.get("x-requested-with", "").lower() == "xmlhttprequest":
        return Response(status_code=401, headers={"Location": location})
    status = 302 if target.method in ("GET", "HEAD", "OPTIONS") else 303
    return Response(status_code=status, headers={"Location": location})


@router.api_route("/forward-auth", methods=_METHODS)
async def forward_auth(
    request: Request,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    users: UserServiceDep,
    credentials: CredentialServiceDep,
    bearer: BearerAuthzServiceDep,
    context: RequestContext,
) -> Response:
    try:
        target = _target_forward_auth(request)
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("forward-auth: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        AuthzImplementation.FORWARD_AUTH,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        _Authenticators(credentials, bearer, users, context),
    )


@router.api_route("/auth-request", methods=_METHODS)
async def auth_request(
    request: Request,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    users: UserServiceDep,
    credentials: CredentialServiceDep,
    bearer: BearerAuthzServiceDep,
    context: RequestContext,
) -> Response:
    try:
        target = _target_auth_request(request)
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("auth-request: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        AuthzImplementation.AUTH_REQUEST,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        _Authenticators(credentials, bearer, users, context),
    )


@router.api_route("/ext-authz/{path:path}", methods=_METHODS)
@router.api_route("/ext-authz", methods=_METHODS)
async def ext_authz(
    request: Request,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    users: UserServiceDep,
    credentials: CredentialServiceDep,
    bearer: BearerAuthzServiceDep,
    context: RequestContext,
) -> Response:
    try:
        target = _target_ext_authz(request, request.path_params.get("path", ""))
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("ext-authz: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        AuthzImplementation.EXT_AUTHZ,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        _Authenticators(credentials, bearer, users, context),
    )

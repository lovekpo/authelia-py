"""Reverse-proxy authorization endpoints.

* ``/authz/forward-auth`` — Traefik / Caddy / Skipper (``X-Forwarded-{Proto,Host,URI,Method}``)
* ``/authz/auth-request`` — NGINX ``auth_request`` (``X-Original-URL``, ``X-Original-Method``)
* ``/authz/ext-authz/{path}`` — Envoy ext_authz (``Host`` + forwarded path)

200 → allowed (with ``Remote-User``/``Remote-Groups``/``Remote-Name``/``Remote-Email``),
401/302/303 → authenticate at the portal, 403 → denied by the rules.
``Proxy-Authorization: Basic …`` is accepted as a first factor.
"""

from __future__ import annotations

import base64
import binascii
import logging
from enum import StrEnum
from urllib.parse import urlsplit

from fastapi import APIRouter, Request, Response

from app.domain.authorization.schemas.authorization import AccessTargetSchema
from app.domain.authorization.services.authz_service import (
    AuthzIdentitySchema,
    AuthzOutcome,
)
from app.domain.session.schemas.session import AuthenticationLevel
from app.entrypoints.api.dependencies import (
    AuthzServiceDep,
    CookieResolverDep,
    CredentialServiceDep,
    RequestContext,
    SessionServiceFactoryDep,
    UserServiceDep,
    client_ip,
    load_active_session,
)
from app.entrypoints.api.session_cookie import portal_login_url
from app.infrastructure.exceptions import AuthenticationFailedError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/authz", tags=["authz"])

_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
_BASIC_CHALLENGE = 'Basic realm="Authorization Required"'


class Implementation(StrEnum):
    FORWARD_AUTH = "forward-auth"
    AUTH_REQUEST = "auth-request"
    EXT_AUTHZ = "ext-authz"


class InvalidTargetError(Exception):
    pass


def _target_forward_auth(request: Request) -> AccessTargetSchema:
    headers = request.headers
    host = headers.get("x-forwarded-host")
    if not host:
        raise InvalidTargetError("missing X-Forwarded-Host")
    return AccessTargetSchema(
        scheme=(headers.get("x-forwarded-proto") or "https").lower(),
        domain=host.split(":")[0].lower(),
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
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    method = request.headers.get("x-original-method") or request.headers.get(
        "x-forwarded-method"
    )
    return AccessTargetSchema(
        scheme=parts.scheme,
        domain=parts.hostname.lower(),
        path=path,
        method=(method or "GET").upper(),
        remote_ip=client_ip(request),
    )


def _target_ext_authz(request: Request, path: str) -> AccessTargetSchema:
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if not host:
        raise InvalidTargetError("missing Host")
    query = request.url.query
    return AccessTargetSchema(
        scheme=(request.headers.get("x-forwarded-proto") or "https").lower(),
        domain=host.split(":")[0].lower(),
        path="/" + path + (f"?{query}" if query else ""),
        method=(request.headers.get("x-forwarded-method") or request.method).upper(),
        remote_ip=client_ip(request),
    )


def _parse_basic(header: str | None) -> tuple[str, str] | None:
    if not header or not header.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(header[6:].strip(), validate=True).decode()
    except binascii.Error, UnicodeDecodeError:
        return None
    username, sep, password = decoded.partition(":")
    return (username, password) if sep and username else None


def _identity_headers(response: Response, identity: AuthzIdentitySchema) -> None:
    if identity.level == AuthenticationLevel.NOT_AUTHENTICATED:
        return
    response.headers["Remote-User"] = identity.username
    response.headers["Remote-Groups"] = ",".join(identity.groups)
    response.headers["Remote-Name"] = identity.display_name
    response.headers["Remote-Email"] = identity.emails[0] if identity.emails else ""


async def _authorize(
    implementation: Implementation,
    request: Request,
    target: AccessTargetSchema,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    users: UserServiceDep,
    credentials: CredentialServiceDep,
    context: RequestContext,
) -> Response:
    cookie = resolver.for_host(target.domain)
    if cookie is None:
        logger.warning(
            "authz: %s is not under any session cookie domain", target.domain
        )
        return Response(status_code=401)

    basic = _parse_basic(request.headers.get("proxy-authorization"))
    if request.headers.get("proxy-authorization") and basic is None:
        return Response(
            status_code=401, headers={"Proxy-Authenticate": _BASIC_CHALLENGE}
        )

    if basic is not None:
        try:
            details = await credentials.verify(
                basic[0], basic[1], context, auth_type="basic"
            )
        except AuthenticationFailedError:
            return Response(
                status_code=401, headers={"Proxy-Authenticate": _BASIC_CHALLENGE}
            )
        identity = AuthzIdentitySchema(
            username=details.username,
            display_name=details.display_name,
            emails=details.emails,
            groups=details.groups,
            level=AuthenticationLevel.ONE_FACTOR,
        )
    else:
        sessions = sessions_for(cookie)
        session = await load_active_session(
            sessions, users, request.cookies.get(cookie.name)
        )
        identity = AuthzIdentitySchema(
            username=session.username,
            display_name=session.display_name,
            emails=session.emails,
            groups=session.groups,
            level=session.level,
        )

    decision = authz.decide(target, identity)
    logger.debug(
        "authz %s %s → policy=%s outcome=%s user=%s",
        target.method,
        target.url,
        decision.policy,
        decision.outcome,
        identity.username or "<anonymous>",
    )
    if decision.outcome is AuthzOutcome.ALLOWED:
        response = Response(status_code=200)
        _identity_headers(response, identity)
        return response
    if decision.outcome is AuthzOutcome.FORBIDDEN:
        return Response(status_code=403)
    if basic is not None:
        # Basic credentials were valid but insufficient (e.g. two_factor required).
        return Response(status_code=403)

    location = portal_login_url(cookie, target.url, target.method)
    if implementation is Implementation.AUTH_REQUEST:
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
    context: RequestContext,
) -> Response:
    try:
        target = _target_forward_auth(request)
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("forward-auth: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        Implementation.FORWARD_AUTH,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        users,
        credentials,
        context,
    )


@router.api_route("/auth-request", methods=_METHODS)
async def auth_request(
    request: Request,
    authz: AuthzServiceDep,
    resolver: CookieResolverDep,
    sessions_for: SessionServiceFactoryDep,
    users: UserServiceDep,
    credentials: CredentialServiceDep,
    context: RequestContext,
) -> Response:
    try:
        target = _target_auth_request(request)
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("auth-request: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        Implementation.AUTH_REQUEST,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        users,
        credentials,
        context,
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
    context: RequestContext,
) -> Response:
    try:
        target = _target_ext_authz(request, request.path_params.get("path", ""))
    except (InvalidTargetError, ValueError) as exc:
        logger.warning("ext-authz: %s", exc)
        return Response(status_code=400)
    return await _authorize(
        Implementation.EXT_AUTHZ,
        request,
        target,
        authz,
        resolver,
        sessions_for,
        users,
        credentials,
        context,
    )

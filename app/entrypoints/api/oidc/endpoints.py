"""OpenID Connect / OAuth 2.0 endpoints.

Wire formats follow the RFCs rather than the ``/api/v1`` JSON conventions: protocol
errors are RFC 6749 JSON (``error``/``error_description``) or redirects to the client.
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

from app.domain.oidc.schemas.oidc import (
    AuthenticatedUserSchema,
    AuthorizationResponseSchema,
    AuthorizeOutcomeKind,
)
from app.domain.oidc.services.authorize_service import AUTHORIZATION_PATH
from app.domain.oidc.services.claims import STANDARD_CLAIMS, ClaimsResolver
from app.domain.oidc.services.client_auth import (
    ASSERTION_ALGORITHMS,
    INTROSPECTION_PATH,
    PAR_PATH,
    REVOCATION_PATH,
    TOKEN_PATH,
)
from app.domain.oidc.services.errors import OAuth2Error
from app.domain.session.schemas.session import UserSessionSchema
from app.entrypoints.api.dependencies import (
    CurrentSession,
    SessionCookie,
    SessionServiceDep,
)
from app.entrypoints.api.oidc.dependencies import (
    AuthorizeServiceDep,
    ClaimsResolverDep,
    ClientAuthenticatorDep,
    Issuer,
    KeyManagerDep,
    OIDCConfigDep,
    TokenServiceDep,
)
from app.entrypoints.api.oidc.responses import deliver
from app.entrypoints.api.oidc.schemas import (
    DiscoveryResponseSchema,
    IntrospectionResponseSchema,
    JWKSResponseSchema,
    PushedRequestResponseSchema,
    TokenResponseSchema,
)
from app.entrypoints.api.session_cookie import clear_session_cookie, portal_login_url
from app.entrypoints.web.rendering import render
from app.infrastructure.config import OIDCConfig

logger = logging.getLogger(__name__)

router = APIRouter(tags=["oidc"])

USERINFO_PATH = "/api/oidc/userinfo"
JWKS_PATH = "/jwks.json"
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


# ---- helpers -----------------------------------------------------------------------


def _cors(request: Request, response: Response, config: OIDCConfig) -> None:
    origin = request.headers.get("origin")
    if origin and origin in config.cors_allowed_origins:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Vary"] = "Origin"


def oauth2_error_response(
    exc: OAuth2Error, request: Request | None = None, config: OIDCConfig | None = None
) -> JSONResponse:
    headers = dict(_NO_STORE)
    if exc.status_code == 401:
        scheme = "Bearer" if exc.error == "invalid_token" else "Basic"
        headers["WWW-Authenticate"] = f'{scheme} error="{exc.error}"'
    response = JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.error, "error_description": exc.description},
        headers=headers,
    )
    if request is not None and config is not None:
        _cors(request, response, config)
    return response


async def _form(request: Request) -> dict[str, str]:
    content_type = request.headers.get("content-type", "")
    if not content_type.startswith(
        ("application/x-www-form-urlencoded", "multipart/form-data")
    ):
        return {}
    form = await request.form()
    return {k: v for k, v in form.items() if isinstance(v, str)}


def _authenticated_user(session: UserSessionSchema) -> AuthenticatedUserSchema | None:
    if session.is_anonymous:
        return None
    return AuthenticatedUserSchema(
        username=session.username,
        level=int(session.level),
        auth_time=session.auth_time,
        first_factor_at=session.first_factor_at,
        amr=session.amr,
    )


# ---- discovery ---------------------------------------------------------------------


def _discovery(
    issuer: str, config: OIDCConfig, algorithms: list[str], claims: ClaimsResolver
) -> DiscoveryResponseSchema:
    grant_types = sorted({g for c in config.clients for g in c.grant_types}) or [
        "authorization_code"
    ]
    methods = ["S256", "plain"] if config.enable_pkce_plain_challenge else ["S256"]
    auth_methods = [
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt",
        "none",
    ]
    return DiscoveryResponseSchema(
        issuer=issuer,
        authorization_endpoint=issuer + AUTHORIZATION_PATH,
        token_endpoint=issuer + TOKEN_PATH,
        userinfo_endpoint=issuer + USERINFO_PATH,
        jwks_uri=issuer + JWKS_PATH,
        introspection_endpoint=issuer + INTROSPECTION_PATH,
        revocation_endpoint=issuer + REVOCATION_PATH,
        pushed_authorization_request_endpoint=issuer + PAR_PATH,
        require_pushed_authorization_requests=config.pushed_authorizations.enforce,
        response_types_supported=["code"],
        response_modes_supported=["form_post", "query", "fragment"],
        grant_types_supported=grant_types,
        subject_types_supported=["public"],
        id_token_signing_alg_values_supported=algorithms,
        scopes_supported=[
            "openid",
            "offline_access",
            "profile",
            "email",
            "groups",
            *claims.custom_scopes,
        ],
        claims_supported=[
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "amr",
            "azp",
            "at_hash",
            *STANDARD_CLAIMS,
            *claims.custom_claims,
        ],
        code_challenge_methods_supported=methods,
        token_endpoint_auth_methods_supported=auth_methods,
        token_endpoint_auth_signing_alg_values_supported=ASSERTION_ALGORITHMS,
        # Public clients (none) may revoke their tokens but not introspect them.
        introspection_endpoint_auth_methods_supported=[
            m for m in auth_methods if m != "none"
        ],
        revocation_endpoint_auth_methods_supported=auth_methods,
        prompt_values_supported=["none", "login", "consent"],
    )


@router.get("/.well-known/openid-configuration", response_model_exclude_none=True)
@router.get("/.well-known/oauth-authorization-server", response_model_exclude_none=True)
async def discovery(
    request: Request,
    response: Response,
    issuer: Issuer,
    config: OIDCConfigDep,
    keys: KeyManagerDep,
    claims: ClaimsResolverDep,
) -> DiscoveryResponseSchema:
    _cors(request, response, config)
    return _discovery(issuer, config, keys.algorithms, claims)


@router.get(JWKS_PATH)
async def jwks(
    request: Request, response: Response, config: OIDCConfigDep, keys: KeyManagerDep
) -> JWKSResponseSchema:
    _cors(request, response, config)
    return JWKSResponseSchema.model_validate(keys.jwks())


# ---- authorization -----------------------------------------------------------------


@router.api_route(AUTHORIZATION_PATH, methods=["GET", "POST"], response_model=None)
async def authorization(
    request: Request,
    service: AuthorizeServiceDep,
    session: CurrentSession,
    sessions: SessionServiceDep,
    cookie: SessionCookie,
) -> Response:
    params = {k: v for k, v in request.query_params.items()}
    if request.method == "POST":
        params.update(await _form(request))
    try:
        parsed = await service.parse(params)
    except OAuth2Error as exc:
        if isinstance(exc.response, AuthorizationResponseSchema):
            return deliver(request, exc.response)
        logger.info("oidc: rejected authorization request: %s", exc)
        return render(
            request,
            "web/oidc_error.html",
            {"oauth_error": exc.error, "oauth_error_description": exc.description},
            status_code=400,
        )
    try:
        outcome = await service.authorize(parsed, _authenticated_user(session))
    except OAuth2Error as exc:
        return deliver(request, service.error_response(parsed, exc))

    match outcome.kind:
        case AuthorizeOutcomeKind.LOGIN:
            response = RedirectResponse(
                portal_login_url(cookie, outcome.url), status_code=302
            )
            if outcome.force_reauthentication and not session.is_anonymous:
                await sessions.destroy(session)
                clear_session_cookie(response, cookie)
            return response
        case AuthorizeOutcomeKind.CONSENT:
            return RedirectResponse(
                f"{cookie.authelia_url}/consent?id={outcome.consent_id}",
                status_code=302,
            )
        case _:
            assert outcome.response is not None
            return deliver(request, outcome.response)


@router.post(
    PAR_PATH,
    status_code=201,
    response_model=PushedRequestResponseSchema,
)
async def pushed_authorization_request(
    request: Request,
    response: Response,
    service: AuthorizeServiceDep,
    clients: ClientAuthenticatorDep,
    authorization: Annotated[str | None, Header()] = None,
) -> PushedRequestResponseSchema | JSONResponse:
    """RFC 9126: the client pushes the authorization request, gets a request_uri."""
    form = await _form(request)
    try:
        client = await clients.authenticate(form, authorization, PAR_PATH)
        pushed = await service.push(client, form)
    except OAuth2Error as exc:
        return oauth2_error_response(exc)
    response.headers.update(_NO_STORE)
    return PushedRequestResponseSchema.model_validate(pushed.model_dump())


# ---- token -------------------------------------------------------------------------


@router.options(TOKEN_PATH)
@router.options(USERINFO_PATH)
async def preflight(request: Request, config: OIDCConfigDep) -> Response:
    response = Response(status_code=204)
    _cors(request, response, config)
    return response


@router.post(
    TOKEN_PATH, response_model=TokenResponseSchema, response_model_exclude_none=True
)
async def token(
    request: Request,
    response: Response,
    service: TokenServiceDep,
    config: OIDCConfigDep,
    authorization: Annotated[str | None, Header()] = None,
) -> TokenResponseSchema | JSONResponse:
    try:
        issued = await service.exchange(await _form(request), authorization)
    except OAuth2Error as exc:
        return oauth2_error_response(exc, request, config)
    response.headers.update(_NO_STORE)
    _cors(request, response, config)
    return TokenResponseSchema.model_validate(issued.model_dump())


@router.api_route(USERINFO_PATH, methods=["GET", "POST"], response_model=None)
async def userinfo(
    request: Request,
    service: TokenServiceDep,
    config: OIDCConfigDep,
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    access_token = None
    if authorization and authorization.lower().startswith("bearer "):
        access_token = authorization[7:].strip()
    elif request.method == "POST":
        access_token = (await _form(request)).get("access_token")
    try:
        claims = await service.userinfo(access_token)
    except OAuth2Error as exc:
        return oauth2_error_response(exc, request, config)
    response = JSONResponse(claims, headers=_NO_STORE)
    _cors(request, response, config)
    return response


@router.post(
    INTROSPECTION_PATH,
    response_model=IntrospectionResponseSchema,
    response_model_exclude_none=True,
)
async def introspection(
    request: Request,
    response: Response,
    service: TokenServiceDep,
    authorization: Annotated[str | None, Header()] = None,
) -> IntrospectionResponseSchema | JSONResponse:
    try:
        result = await service.introspect(await _form(request), authorization)
    except OAuth2Error as exc:
        return oauth2_error_response(exc)
    response.headers.update(_NO_STORE)
    return IntrospectionResponseSchema.model_validate(result.model_dump())


@router.post(REVOCATION_PATH, response_model=None)
async def revocation(
    request: Request,
    service: TokenServiceDep,
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    try:
        await service.revoke(await _form(request), authorization)
    except OAuth2Error as exc:
        return oauth2_error_response(exc)
    return Response(status_code=200, headers=_NO_STORE)

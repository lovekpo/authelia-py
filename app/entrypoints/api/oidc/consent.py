"""Consent page (HTML) for the OIDC authorization flow."""

from __future__ import annotations

from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Query, Request, Response
from fastapi.responses import RedirectResponse

from app.entrypoints.api.dependencies import CurrentSession, SessionCookie
from app.entrypoints.api.oidc.dependencies import AuthorizeServiceDep, OIDCConfigDep
from app.entrypoints.api.oidc.responses import deliver
from app.entrypoints.api.session_cookie import portal_login_url
from app.entrypoints.web.rendering import CSRFProtected, render
from app.infrastructure.exceptions import ForbiddenError, NotFoundError

router = APIRouter(include_in_schema=False)

SCOPE_DESCRIPTIONS = {
    "openid": "Use OpenID to verify your identity",
    "offline_access": "Automatically refresh these permissions without user interaction",
    "profile": "Access your display name and username",
    "email": "Access your email addresses",
    "groups": "Access your group membership",
}


def _error_page(request: Request, exc: Exception, status_code: int) -> Response:
    return render(
        request,
        "web/oidc_error.html",
        {"oauth_error": "invalid_request", "oauth_error_description": str(exc)},
        status_code=status_code,
    )


@router.get("/consent", response_model=None)
async def consent_page(
    request: Request,
    session: CurrentSession,
    cookie: SessionCookie,
    service: AuthorizeServiceDep,
    config: OIDCConfigDep,
    id: Annotated[str, Query(max_length=64)] = "",
) -> Response:
    if session.is_anonymous:
        target = f"{cookie.authelia_url}/consent?{urlencode({'id': id})}"
        return RedirectResponse(portal_login_url(cookie, target), status_code=302)
    try:
        view = await service.consent_view(id, session.username)
    except NotFoundError as exc:
        return _error_page(request, exc, 404)
    except ForbiddenError as exc:
        return _error_page(request, exc, 403)
    return render(
        request,
        "web/consent.html",
        {
            "consent": view,
            "username": session.display_name or session.username,
            "scope_descriptions": {
                **SCOPE_DESCRIPTIONS,
                **{
                    name: scope.description
                    for name, scope in config.scopes.items()
                    if scope.description
                },
            },
        },
    )


@router.post("/consent", response_model=None)
async def consent_submit(
    request: Request,
    _csrf: CSRFProtected,
    session: CurrentSession,
    service: AuthorizeServiceDep,
    id: Annotated[str, Form(max_length=64)],
    decision: Annotated[str, Form()],
    remember: Annotated[str | None, Form()] = None,
) -> Response:
    if session.is_anonymous:
        return _error_page(request, ForbiddenError("You are not signed in."), 401)
    try:
        target = await service.respond_consent(
            id,
            session.username,
            accept=decision == "accept",
            remember=remember in ("on", "true", "1"),
        )
    except NotFoundError as exc:
        return _error_page(request, exc, 404)
    except ForbiddenError as exc:
        return _error_page(request, exc, 403)
    return deliver(request, target, status_code=303)

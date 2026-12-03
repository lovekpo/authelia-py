"""Jinja2 page rendering with a double-submit CSRF token.

Every rendered page carries ``csrf_token``; the same value lives in a host-only,
SameSite=Strict cookie. State-changing form posts verify both match with ``verify_csrf``.

Over HTTPS the cookie is ``__Host-authelia_csrf``: browsers refuse that name from any
other host, so a sibling subdomain (one of the protected apps, all "same-site") cannot
plant a known token with ``Domain=<parent>`` and forge a matching form post.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.entrypoints.api.dependencies import forwarded_proto
from app.infrastructure.config import settings
from app.infrastructure.crypto import constant_time_equals, random_token
from app.infrastructure.exceptions import ForbiddenError
from app.infrastructure.i18n import N_, get_locale
from app.infrastructure.templating import template_env

CSRF_COOKIE = "authelia_csrf"  # plain HTTP (development) only
CSRF_COOKIE_SECURE = "__Host-authelia_csrf"

templates = Jinja2Templates(env=template_env)


class CSRFError(ForbiddenError):
    default_message = N_(
        "Invalid or missing CSRF token. Reload the page and try again."
    )


def is_https(request: Request) -> bool:
    return forwarded_proto(request) == "https"


def csrf_cookie_name(request: Request) -> str:
    return CSRF_COOKIE_SECURE if is_https(request) else CSRF_COOKIE


def csrf_token_for(request: Request) -> tuple[str, bool]:
    """(token, is_new) — reuse the cookie value when present."""
    existing = request.cookies.get(csrf_cookie_name(request))
    if existing and 20 <= len(existing) <= 128:
        return existing, False
    return random_token(32), True


def render(
    request: Request,
    template: str,
    context: dict[str, Any] | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    token, is_new = csrf_token_for(request)
    # Where the language switcher returns to. A page rendered by a form POST has no
    # GET route at its URL, so it goes back to the start page instead.
    return_to = "/"
    if request.method == "GET":
        return_to = request.url.path + (
            f"?{request.url.query}" if request.url.query else ""
        )
    page_context = {
        "csrf_token": token,
        "return_to": return_to,
        "theme": settings.theme,
        "error": None,
        "message": None,
        **(context or {}),
    }
    response = templates.TemplateResponse(
        request, template, page_context, status_code=status_code
    )
    if is_new:
        response.set_cookie(
            csrf_cookie_name(request),
            token,
            httponly=True,
            samesite="strict",
            secure=is_https(request),
            path="/",
        )
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Language"] = get_locale()
    response.headers["Vary"] = "Accept-Language, Cookie"
    return response


def verify_csrf(request: Request, csrf_token: Annotated[str, Form()] = "") -> None:
    cookie = request.cookies.get(csrf_cookie_name(request), "")
    if not cookie or not csrf_token or not constant_time_equals(cookie, csrf_token):
        raise CSRFError


CSRFProtected = Annotated[None, Depends(verify_csrf)]

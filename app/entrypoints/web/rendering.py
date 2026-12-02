"""Jinja2 page rendering with a double-submit CSRF token.

Every rendered page carries ``csrf_token``; the same value lives in the ``authelia_csrf``
cookie (host-only, SameSite=Strict). State-changing form posts verify both match with
``verify_csrf``. JSON API calls made from the pages send it as ``X-CSRF-Token``.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.infrastructure.config import settings
from app.infrastructure.crypto import constant_time_equals, random_token
from app.infrastructure.exceptions import ForbiddenError
from app.infrastructure.templating import template_env

CSRF_COOKIE = "authelia_csrf"

templates = Jinja2Templates(env=template_env)


class CSRFError(ForbiddenError):
    default_message = "Invalid or missing CSRF token. Reload the page and try again."


def csrf_token_for(request: Request) -> tuple[str, bool]:
    """(token, is_new) — reuse the cookie value when present."""
    existing = request.cookies.get(CSRF_COOKIE)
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
    page_context = {
        "csrf_token": token,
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
            CSRF_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            path="/",
        )
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def verify_csrf(request: Request, csrf_token: Annotated[str, Form()] = "") -> None:
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if not cookie or not csrf_token or not constant_time_equals(cookie, csrf_token):
        raise CSRFError


def verify_csrf_header(request: Request) -> None:
    cookie = request.cookies.get(CSRF_COOKIE, "")
    header = request.headers.get("x-csrf-token", "")
    if not cookie or not header or not constant_time_equals(cookie, header):
        raise CSRFError


CSRFProtected = Annotated[None, Depends(verify_csrf)]

"""Session cookie + post-login redirection helpers shared by the API and the HTML portal."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlencode

from fastapi import Response

from app.domain.session.schemas.cookie import SessionCookieSchema
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.cookie_resolver import CookieResolver
from app.domain.session.services.session_service import SessionService
from app.infrastructure.config import settings


def cookie_domain_attribute(domain: str) -> str | None:
    """The ``Domain`` attribute for a cookie domain, or None for a host-only cookie.

    Browsers drop cookies whose ``Domain`` is a single label (``localhost``) or an IP
    address, so those get a host-only cookie: it is valid for that host only, which is
    all such a domain can cover anyway.
    """
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain if "." in domain else None
    return None


def write_session_cookie(
    response: Response, sessions: SessionService, session: UserSessionSchema
) -> None:
    cookie = sessions.cookie
    max_age = (
        int(sessions.ttl(session).total_seconds())
        if session.keep_me_logged_in
        else None
    )
    response.set_cookie(
        key=cookie.name,
        value=session.session_id,
        max_age=max_age,
        domain=cookie_domain_attribute(cookie.domain),
        path="/",
        secure=cookie.secure,
        httponly=True,
        samesite=cookie.same_site,  # type: ignore[arg-type]
    )


def clear_session_cookie(response: Response, cookie: SessionCookieSchema) -> None:
    response.delete_cookie(
        key=cookie.name,
        domain=cookie_domain_attribute(cookie.domain),
        path="/",
        secure=cookie.secure,
        httponly=True,
        samesite=cookie.same_site,  # type: ignore[arg-type]
    )


def allow_http_redirects() -> bool:
    return settings.app_env != "production"


def safe_target(target_url: str | None, resolver: CookieResolver) -> str | None:
    if target_url and resolver.is_safe_redirection(
        target_url, allow_http=allow_http_redirects()
    ):
        return target_url
    return None


def redirect_after_authentication(
    target_url: str | None, cookie: SessionCookieSchema, resolver: CookieResolver
) -> str | None:
    """Where the browser goes once the required level is reached.

    A safe ``target_url`` wins, then the cookie's ``default_redirection_url``; None
    means "stay on the portal".
    """
    return safe_target(target_url, resolver) or cookie.default_redirection_url or None


def portal_login_url(
    cookie: SessionCookieSchema, target_url: str, method: str | None = None
) -> str:
    query = {"rd": target_url}
    if method:
        query["rm"] = method
    return f"{cookie.authelia_url}/?{urlencode(query)}"

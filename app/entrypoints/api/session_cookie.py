"""Session cookie + post-login redirection helpers shared by the API and the HTML portal."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlencode

from fastapi import Request, Response

from app.domain.session.schemas.account import RememberedAccountSchema
from app.domain.session.schemas.cookie import SessionCookieSchema
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.account_chooser import (
    decode_accounts,
    encode_accounts,
    mark_signed_out,
    remember,
)
from app.domain.session.services.cookie_resolver import CookieResolver
from app.domain.session.services.session_service import SessionService
from app.entrypoints.api.dependencies import forwarded_proto
from app.infrastructure.config import settings

# Account chooser list. Host-only on the portal (no Domain attribute), so protected
# apps on sibling subdomains never receive it; ``__Host-`` pins that over HTTPS.
ACCOUNTS_COOKIE = "authelia_accounts"  # plain HTTP (development) only
ACCOUNTS_COOKIE_SECURE = "__Host-authelia_accounts"
ACCOUNTS_COOKIE_MAX_AGE = 180 * 24 * 3600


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


def _accounts_cookie_name(request: Request) -> str:
    return (
        ACCOUNTS_COOKIE_SECURE
        if forwarded_proto(request) == "https"
        else ACCOUNTS_COOKIE
    )


def read_accounts(request: Request) -> list[RememberedAccountSchema]:
    return decode_accounts(request.cookies.get(_accounts_cookie_name(request)))


def write_accounts(
    response: Response, request: Request, accounts: list[RememberedAccountSchema]
) -> None:
    name = _accounts_cookie_name(request)
    secure = name == ACCOUNTS_COOKIE_SECURE
    if not accounts:
        response.delete_cookie(
            name, path="/", secure=secure, httponly=True, samesite="lax"
        )
        return
    response.set_cookie(
        name,
        encode_accounts(accounts),
        max_age=ACCOUNTS_COOKIE_MAX_AGE,
        path="/",
        secure=secure,
        httponly=True,
        samesite="lax",
    )


def mark_accounts_signed_out(
    response: Response, request: Request, *usernames: str
) -> None:
    """Keep the accounts in the chooser, as signed out (all of them when empty)."""
    accounts = read_accounts(request)
    if accounts:
        names = usernames or tuple(a.username for a in accounts)
        write_accounts(response, request, mark_signed_out(accounts, *names))


def write_session_cookie(
    response: Response,
    sessions: SessionService,
    session: UserSessionSchema,
    request: Request,
) -> None:
    """Hand out ``session``'s cookie and, once signed in, record it for the chooser.

    Every privilege change issues a new session id, so this is the one place that
    keeps the account list pointing at each account's live session.
    """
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
    if not session.is_anonymous:
        write_accounts(response, request, remember(read_accounts(request), session))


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

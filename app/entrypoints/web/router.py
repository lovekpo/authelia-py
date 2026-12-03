"""Server-rendered login portal (Jinja2).

Password, password-reset and logout flows are plain HTML forms (POST → redirect).
Second factor and settings pages are rendered here and drive the JSON API
(``/api/v1/...``) from ``static/portal.js`` because WebAuthn needs the browser API.
"""

from __future__ import annotations

import re
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from app.domain.authorization.services.authz_service import AuthzService
from app.domain.regulation.schemas.regulation import RequestContextSchema
from app.domain.session.schemas.cookie import SessionCookieSchema
from app.domain.session.schemas.session import AuthenticationLevel, UserSessionSchema
from app.domain.session.services.account_chooser import (
    AccountChooserService,
    find_account,
    forget,
)
from app.domain.session.services.cookie_resolver import CookieResolver
from app.entrypoints.api.dependencies import (
    AccountChooserDep,
    AuthzServiceDep,
    CookieResolverDep,
    CurrentSession,
    ElevationServiceDep,
    FirstFactorServiceDep,
    PasswordResetServiceDep,
    PortalURL,
    RequestContext,
    SessionCookie,
    SessionServiceDep,
)
from app.entrypoints.api.session_cookie import (
    clear_session_cookie,
    mark_accounts_signed_out,
    read_accounts,
    redirect_after_authentication,
    safe_target,
    write_accounts,
    write_session_cookie,
)
from app.entrypoints.api.v1.endpoints.first_factor import needs_second_factor
from app.entrypoints.web.rendering import CSRFProtected, is_https, render
from app.infrastructure.config import settings
from app.infrastructure.exceptions import AutheliaError, AuthenticationFailedError
from app.infrastructure.i18n import (
    LANGUAGE_COOKIE,
    LANGUAGE_COOKIE_MAX_AGE,
    SUPPORTED_LOCALES,
)
from app.infrastructure.i18n import gettext as _

web_router = APIRouter(include_in_schema=False)

Target = Annotated[str | None, Query(alias="rd", max_length=4096)]
TargetMethod = Annotated[str | None, Query(alias="rm", max_length=10)]


def _with_target(
    path: str, target: str | None, method: str | None = None, **extra: str
) -> str:
    pairs = (("rd", target), ("rm", method), *extra.items())
    query = {k: v for k, v in pairs if v}
    return f"{path}?{urlencode(query)}" if query else path


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


# A path on this host: "/x", never "//evil" or "/\\evil" (browsers read both as hosts).
_LOCAL_PATH = re.compile(r"/(?![/\\])[^\\\x00-\x20\x7f]*")


def _local_path(path: str) -> str:
    return path if _LOCAL_PATH.fullmatch(path) else "/"


def _portal_context(target: str | None, method: str | None = None) -> dict:
    return {
        "target": target or "",
        "target_method": method or "",
        "password_reset_enabled": not settings.authentication_backend.password_reset.disable,
        "passkey_login": settings.webauthn.enable_passkey_login
        and not settings.webauthn.disable,
        "available_methods": settings.available_second_factor_methods,
    }


# --- login -----------------------------------------------------------------------------


@web_router.get("/", response_class=HTMLResponse)
async def index(
    request: Request,
    session: CurrentSession,
    cookie: SessionCookie,
    resolver: CookieResolverDep,
    authz: AuthzServiceDep,
    context: RequestContext,
    chooser: AccountChooserDep,
    rd: Target = None,
    rm: TargetMethod = None,
    other: Annotated[bool, Query()] = False,
    u: Annotated[str, Query(max_length=256)] = "",
) -> Response:
    target = safe_target(rd, resolver)
    accounts = read_accounts(request)
    if not other:
        if session.level >= AuthenticationLevel.ONE_FACTOR:
            return _after_sign_in(session, target, rm, cookie, resolver, authz, context)
        if accounts:
            return await _render_chooser(request, chooser, session, target, rm)
    return render(
        request,
        "web/login.html",
        {
            **_portal_context(target, rm),
            "remember_me": cookie.remember_me_enabled,
            "username": u,
            "has_accounts": bool(accounts),
        },
    )


def _after_sign_in(
    session: UserSessionSchema,
    target: str | None,
    method: str | None,
    cookie: SessionCookieSchema,
    resolver: CookieResolver,
    authz: AuthzService,
    context: RequestContextSchema,
) -> RedirectResponse:
    """Where a signed-in browser goes: second factor, the target, or the portal."""
    two_factor_needed = needs_second_factor(
        authz, target, method, session.username, session.groups, context.remote_ip
    )
    if session.level < AuthenticationLevel.TWO_FACTOR and two_factor_needed:
        return _redirect(_with_target("/2fa", target, method))
    destination = redirect_after_authentication(target, cookie, resolver)
    if target and destination:
        return _redirect(destination)
    return _redirect("/authenticated")


async def _render_chooser(
    request: Request,
    chooser: AccountChooserService,
    session: UserSessionSchema,
    target: str | None,
    method: str | None,
) -> Response:
    choices = await chooser.choices(read_accounts(request), session)
    return render(
        request,
        "web/accounts.html",
        {
            **_portal_context(target, method),
            "accounts": choices,
            "add_account_url": _with_target("/", target, method, other="1"),
        },
    )


# --- account chooser --------------------------------------------------------------------


@web_router.get("/accounts", response_class=HTMLResponse)
async def accounts_page(
    request: Request,
    session: CurrentSession,
    resolver: CookieResolverDep,
    chooser: AccountChooserDep,
    rd: Target = None,
    rm: TargetMethod = None,
) -> Response:
    """Switch to or add an account, also while signed in."""
    target = safe_target(rd, resolver)
    if not read_accounts(request):
        return _redirect(_with_target("/", target, rm, other="1"))
    return await _render_chooser(request, chooser, session, target, rm)


@web_router.post("/accounts/switch")
async def accounts_switch(
    request: Request,
    _csrf: CSRFProtected,
    sessions: SessionServiceDep,
    chooser: AccountChooserDep,
    authz: AuthzServiceDep,
    cookie: SessionCookie,
    resolver: CookieResolverDep,
    context: RequestContext,
    username: Annotated[str, Form(max_length=256)] = "",
    rd: Annotated[str, Form(max_length=4096)] = "",
    rm: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    target = safe_target(rd or None, resolver)
    accounts = read_accounts(request)
    switched = await chooser.switch(accounts, username)
    if switched is None:
        # Signed out (or never listed): sign in again with the username filled in.
        known = find_account(accounts, username) is not None
        response = _redirect(
            _with_target("/", target, rm, other="1", u=username if known else "")
        )
        if known:
            mark_accounts_signed_out(response, request, username)
        return response
    response = _after_sign_in(switched, target, rm, cookie, resolver, authz, context)
    write_session_cookie(response, sessions, switched, request)
    return response


@web_router.post("/accounts/remove")
async def accounts_remove(
    request: Request,
    _csrf: CSRFProtected,
    session: CurrentSession,
    sessions: SessionServiceDep,
    chooser: AccountChooserDep,
    resolver: CookieResolverDep,
    username: Annotated[str, Form(max_length=256)] = "",
    rd: Annotated[str, Form(max_length=4096)] = "",
    rm: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    """Sign the account out on this browser and drop it from the chooser."""
    accounts = read_accounts(request)
    await chooser.sign_out(accounts, username)
    response = _redirect(_with_target("/", safe_target(rd or None, resolver), rm))
    if session.username == username:
        await sessions.destroy(session)
        clear_session_cookie(response, sessions.cookie)
    write_accounts(response, request, forget(accounts, username))
    return response


@web_router.post("/login")
async def login_submit(
    request: Request,
    _csrf: CSRFProtected,
    session: CurrentSession,
    first_factor: FirstFactorServiceDep,
    sessions: SessionServiceDep,
    authz: AuthzServiceDep,
    cookie: SessionCookie,
    resolver: CookieResolverDep,
    context: RequestContext,
    username: Annotated[str, Form(max_length=256)] = "",
    password: Annotated[str, Form(max_length=1024)] = "",
    keep_me_logged_in: Annotated[bool, Form()] = False,
    rd: Annotated[str, Form(max_length=4096)] = "",
    rm: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    target = safe_target(rd or None, resolver)
    page = {
        **_portal_context(target, rm),
        "remember_me": cookie.remember_me_enabled,
        "username": username,
        "has_accounts": bool(read_accounts(request)),
    }
    if not username or not password:
        return render(
            request,
            "web/login.html",
            {**page, "error": _("Enter your credentials.")},
            400,
        )
    try:
        session = await first_factor.login(
            session,
            username,
            password,
            keep_me_logged_in=keep_me_logged_in,
            context=context,
        )
    except AuthenticationFailedError as exc:
        return render(
            request, "web/login.html", {**page, "error": exc.localized()}, 401
        )
    except AutheliaError as exc:
        return render(
            request, "web/login.html", {**page, "error": exc.localized()}, 503
        )
    if needs_second_factor(
        authz, target, rm, session.username, session.groups, context.remote_ip
    ):
        response = _redirect(_with_target("/2fa", target, rm))
    else:
        destination = redirect_after_authentication(target, cookie, resolver)
        response = _redirect(destination or "/authenticated")
    write_session_cookie(response, sessions, session, request)
    return response


@web_router.get("/2fa", response_class=HTMLResponse)
async def second_factor(
    request: Request,
    session: CurrentSession,
    rd: Target = None,
    rm: TargetMethod = None,
) -> Response:
    if session.level < AuthenticationLevel.ONE_FACTOR:
        return _redirect(_with_target("/", rd, rm))
    if not settings.available_second_factor_methods:
        return _redirect("/authenticated")
    return render(
        request,
        "web/second_factor.html",
        {
            **_portal_context(rd, rm),
            "display_name": session.display_name or session.username,
            "duo_self_enrollment": settings.duo_api.enable_self_enrollment,
        },
    )


@web_router.get("/authenticated", response_class=HTMLResponse)
async def authenticated(request: Request, session: CurrentSession) -> Response:
    if session.level < AuthenticationLevel.ONE_FACTOR:
        return _redirect("/")
    return render(
        request,
        "web/authenticated.html",
        {
            "display_name": session.display_name or session.username,
            "level": int(session.level),
            "available_methods": settings.available_second_factor_methods,
            "multiple_accounts": len(read_accounts(request)) > 1,
        },
    )


@web_router.post("/logout")
async def logout(
    request: Request,
    _csrf: CSRFProtected,
    session: CurrentSession,
    sessions: SessionServiceDep,
    chooser: AccountChooserDep,
    resolver: CookieResolverDep,
    rd: Annotated[str, Form(max_length=4096)] = "",
    all: Annotated[bool, Form()] = False,  # noqa: A002 - form field name
) -> Response:
    """Sign out the current account, or with ``all`` every account on this browser.

    Signed-out accounts stay in the chooser (with a password prompt) until removed.
    """
    await sessions.destroy(session)
    response = _redirect(safe_target(rd or None, resolver) or "/")
    clear_session_cookie(response, sessions.cookie)
    if all:
        await chooser.sign_out(read_accounts(request))
        mark_accounts_signed_out(response, request)
    elif not session.is_anonymous:
        mark_accounts_signed_out(response, request, session.username)
    return response


@web_router.get("/logout")
async def logout_page(
    request: Request, session: CurrentSession, rd: Target = None
) -> Response:
    """GET shows a confirmation form (logging out on GET would allow CSRF logouts)."""
    return render(
        request,
        "web/logout.html",
        {
            "target": rd or "",
            "signed_in": not session.is_anonymous,
            "multiple_accounts": len(read_accounts(request)) > 1,
        },
    )


# --- settings --------------------------------------------------------------------------


@web_router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request, session: CurrentSession, elevation: ElevationServiceDep
) -> Response:
    if session.level < AuthenticationLevel.ONE_FACTOR:
        return _redirect(_with_target("/", "", None))
    backend = settings.authentication_backend
    return render(
        request,
        "web/settings.html",
        {
            "display_name": session.display_name or session.username,
            "emails": session.emails,
            "available_methods": settings.available_second_factor_methods,
            "password_change_enabled": not backend.password_change.disable,
            "elevated": elevation.state(session).elevated,
        },
    )


# --- password reset ---------------------------------------------------------------------


def _reset_disabled() -> bool:
    return settings.authentication_backend.password_reset.disable


@web_router.get("/reset-password/start", response_class=HTMLResponse)
async def reset_password_start_page(request: Request) -> Response:
    if _reset_disabled():
        return _redirect("/")
    return render(request, "web/reset_password_start.html")


@web_router.post("/reset-password/start", response_class=HTMLResponse)
async def reset_password_start(
    request: Request,
    _csrf: CSRFProtected,
    service: PasswordResetServiceDep,
    portal: PortalURL,
    context: RequestContext,
    username: Annotated[str, Form(max_length=256)] = "",
) -> Response:
    if _reset_disabled():
        return _redirect("/")
    if not username:
        return render(
            request,
            "web/reset_password_start.html",
            {"error": _("Enter your username.")},
            400,
        )
    try:
        await service.start(username, portal, context)
    except AutheliaError as exc:
        return render(
            request, "web/reset_password_start.html", {"error": exc.localized()}, 503
        )
    return render(
        request,
        "web/message.html",
        {
            "title": _("Check your email"),
            "message": _(
                "If the account exists, an email with a reset link has been sent."
            ),
        },
    )


@web_router.get("/reset-password/finish", response_class=HTMLResponse)
async def reset_password_finish_page(
    request: Request,
    service: PasswordResetServiceDep,
    token: Annotated[str, Query(max_length=512)] = "",
) -> Response:
    try:
        await service.validate(token)
    except AutheliaError as exc:
        return render(
            request,
            "web/message.html",
            {"title": _("Reset password"), "error": exc.localized()},
            403,
        )
    return render(request, "web/reset_password_finish.html", {"token": token})


@web_router.post("/reset-password/finish", response_class=HTMLResponse)
async def reset_password_finish(
    request: Request,
    _csrf: CSRFProtected,
    service: PasswordResetServiceDep,
    sessions: SessionServiceDep,
    context: RequestContext,
    token: Annotated[str, Form(max_length=512)] = "",
    password: Annotated[str, Form(max_length=1024)] = "",
    password_confirm: Annotated[str, Form(max_length=1024)] = "",
) -> Response:
    page = {"token": token}
    if password != password_confirm:
        return render(
            request,
            "web/reset_password_finish.html",
            {**page, "error": _("Passwords do not match.")},
            400,
        )
    try:
        username = await service.complete(token, password, context)
    except AutheliaError as exc:
        return render(
            request,
            "web/reset_password_finish.html",
            {**page, "error": exc.localized()},
            400,
        )
    await sessions.destroy_all_for_user(username, keep=None)
    return render(
        request,
        "web/message.html",
        {
            "title": _("Password changed"),
            "message": _("Your password has been reset. You can now sign in."),
        },
    )


# Emailed revoke links only show a confirmation (GET is safe): mail security scanners
# open every link in a message and would otherwise revoke it before the user sees it.


@web_router.get("/reset-password/revoke", response_class=HTMLResponse)
async def reset_password_revoke_confirm(
    request: Request, token: Annotated[str, Query(max_length=512)] = ""
) -> Response:
    return render(
        request,
        "web/confirm_revoke.html",
        {
            "title": _("Revoke reset link"),
            "prompt": _(
                "Didn't ask to reset your password? Revoke the link so it can't "
                "be used."
            ),
            "action": "/reset-password/revoke",
            "field": "token",
            "value": token,
            "button": _("Revoke link"),
        },
    )


@web_router.post("/reset-password/revoke", response_class=HTMLResponse)
async def reset_password_revoke(
    request: Request,
    _csrf: CSRFProtected,
    service: PasswordResetServiceDep,
    token: Annotated[str, Form(max_length=512)] = "",
) -> Response:
    revoked = await service.revoke(token) if token else False
    return render(
        request,
        "web/message.html",
        {
            "title": _("Reset link revoked") if revoked else _("Nothing to revoke"),
            "message": _("The password reset link can no longer be used.")
            if revoked
            else _("The link was already used, expired or revoked."),
        },
    )


@web_router.get("/revoke/one-time-code", response_class=HTMLResponse)
async def revoke_one_time_code_confirm(
    request: Request, id: Annotated[str, Query(max_length=64)] = ""
) -> Response:
    return render(
        request,
        "web/confirm_revoke.html",
        {
            "title": _("Revoke one-time code"),
            "prompt": _("Didn't request this code? Revoke it so it can't be used."),
            "action": "/revoke/one-time-code",
            "field": "id",
            "value": id,
            "button": _("Revoke code"),
        },
    )


@web_router.post("/revoke/one-time-code", response_class=HTMLResponse)
async def revoke_one_time_code(
    request: Request,
    _csrf: CSRFProtected,
    elevation: ElevationServiceDep,
    id: Annotated[str, Form(max_length=64)] = "",
) -> Response:
    revoked = await elevation.revoke_code(id) if id else False
    return render(
        request,
        "web/message.html",
        {
            "title": _("Code revoked") if revoked else _("Nothing to revoke"),
            "message": _("The one-time code can no longer be used.")
            if revoked
            else _("The code was already used, expired or revoked."),
        },
    )


# --- language ---------------------------------------------------------------------------


@web_router.post("/language")
async def set_language(
    request: Request,
    _csrf: CSRFProtected,
    lang: Annotated[str, Form(max_length=16)] = "",
    rd: Annotated[str, Form(max_length=4096)] = "/",
) -> Response:
    """Footer language switcher: remember the choice, back to the same page."""
    response = _redirect(_local_path(rd))
    if lang in SUPPORTED_LOCALES:
        response.set_cookie(
            LANGUAGE_COOKIE,
            lang,
            max_age=LANGUAGE_COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
            secure=is_https(request),
            path="/",
        )
    return response

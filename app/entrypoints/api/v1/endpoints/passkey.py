"""Passkey sign-in (WebAuthn discoverable credential as the first factor)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response

from app.entrypoints.api.dependencies import (
    CookieResolverDep,
    CurrentSession,
    RelyingParty,
    RequestContext,
    SessionServiceDep,
    UserServiceDep,
    WebAuthnServiceDep,
)
from app.entrypoints.api.session_cookie import (
    redirect_after_authentication,
    safe_target,
    write_session_cookie,
)
from app.entrypoints.api.v1.endpoints.second_factor_totp import MethodDisabledError
from app.entrypoints.api.v1.schemas.requests import PasskeySignRequestSchema
from app.entrypoints.api.v1.schemas.responses import RedirectResponseSchema
from app.infrastructure.config import settings
from app.infrastructure.exceptions import AuthenticationFailedError


def require_passkey_login() -> None:
    if settings.webauthn.disable or not settings.webauthn.enable_passkey_login:
        raise MethodDisabledError


router = APIRouter(
    prefix="/firstfactor/passkey",
    tags=["authentication"],
    dependencies=[Depends(require_passkey_login)],
)


@router.get("")
async def passkey_options(
    response: Response,
    request: Request,
    session: CurrentSession,
    webauthn: WebAuthnServiceDep,
    sessions: SessionServiceDep,
    rp: RelyingParty,
) -> dict[str, Any]:
    options = await webauthn.passkey_options(session, rp)
    # The (possibly anonymous) session now carries the challenge: hand out its cookie.
    write_session_cookie(response, sessions, session, request)
    return options


@router.post("")
async def passkey_sign(
    body: PasskeySignRequestSchema,
    response: Response,
    request: Request,
    session: CurrentSession,
    webauthn: WebAuthnServiceDep,
    sessions: SessionServiceDep,
    users: UserServiceDep,
    resolver: CookieResolverDep,
    rp: RelyingParty,
    context: RequestContext,
) -> RedirectResponseSchema:
    result = await webauthn.verify_passkey(session, rp, body.credential, context)
    details = await users.get_details(result.username)
    if details is None:
        raise AuthenticationFailedError("passkey_user_vanished")
    session = await sessions.mark_first_factor(
        session,
        details,
        keep_me_logged_in=body.keep_me_logged_in,
        amr=["hwk"],
    )
    if result.user_verified:
        # Possession (authenticator) + inherence/knowledge (UV) = two factors.
        session = await sessions.mark_second_factor(session, ["hwk", "user"])
    write_session_cookie(response, sessions, session, request)
    if not result.user_verified and settings.available_second_factor_methods:
        return RedirectResponseSchema(redirect=None)
    return RedirectResponseSchema(
        redirect=redirect_after_authentication(
            safe_target(body.target_url, resolver), sessions.cookie, resolver
        )
    )

from __future__ import annotations

from fastapi import APIRouter, Request, Response

from app.entrypoints.api.dependencies import (
    AuthzServiceDep,
    CookieResolverDep,
    CurrentSession,
    FirstFactorServiceDep,
    RequestContext,
    SessionCookie,
    SessionServiceDep,
)
from app.entrypoints.api.session_cookie import (
    clear_session_cookie,
    mark_accounts_signed_out,
    redirect_after_authentication,
    safe_target,
    write_session_cookie,
)
from app.entrypoints.api.v1.schemas.requests import (
    FirstFactorRequestSchema,
    LogoutRequestSchema,
)
from app.entrypoints.api.v1.schemas.responses import (
    LogoutResponseSchema,
    RedirectResponseSchema,
)
from app.infrastructure.config import settings

router = APIRouter(tags=["authentication"])


def needs_second_factor(
    authz: AuthzServiceDep,
    target_url: str | None,
    method: str | None,
    username: str,
    groups: list[str],
    remote_ip: str | None,
) -> bool:
    return authz.requires_second_factor(
        target_url,
        method,
        username,
        groups,
        remote_ip,
        bool(settings.available_second_factor_methods),
    )


@router.post("/firstfactor")
async def first_factor(
    body: FirstFactorRequestSchema,
    response: Response,
    request: Request,
    session: CurrentSession,
    first_factor: FirstFactorServiceDep,
    sessions: SessionServiceDep,
    authz: AuthzServiceDep,
    cookie: SessionCookie,
    resolver: CookieResolverDep,
    context: RequestContext,
) -> RedirectResponseSchema:
    session = await first_factor.login(
        session,
        body.username,
        body.password,
        keep_me_logged_in=body.keep_me_logged_in,
        context=context,
    )
    write_session_cookie(response, sessions, session, request)
    target_url = safe_target(body.target_url, resolver)
    if needs_second_factor(
        authz,
        target_url,
        body.request_method,
        session.username,
        session.groups,
        context.remote_ip,
    ):
        return RedirectResponseSchema(redirect=None)
    return RedirectResponseSchema(
        redirect=redirect_after_authentication(target_url, cookie, resolver)
    )


@router.post("/logout")
async def logout(
    body: LogoutRequestSchema,
    response: Response,
    request: Request,
    session: CurrentSession,
    sessions: SessionServiceDep,
    resolver: CookieResolverDep,
) -> LogoutResponseSchema:
    await sessions.destroy(session)
    clear_session_cookie(response, sessions.cookie)
    if not session.is_anonymous:
        mark_accounts_signed_out(response, request, session.username)
    return LogoutResponseSchema(
        safe_target_url=safe_target(body.target_url, resolver) is not None
    )

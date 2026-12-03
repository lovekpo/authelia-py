from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response

from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.cookie_resolver import CookieResolver
from app.domain.session.services.session_service import SessionService
from app.entrypoints.api.dependencies import (
    CookieResolverDep,
    ElevatedSession,
    OneFactorSession,
    RequestContext,
    SessionServiceDep,
    TOTPServiceDep,
)
from app.entrypoints.api.session_cookie import (
    redirect_after_authentication,
    safe_target,
    write_session_cookie,
)
from app.entrypoints.api.v1.schemas.requests import (
    TOTPRegisterFinishRequestSchema,
    TOTPSignRequestSchema,
)
from app.entrypoints.api.v1.schemas.responses import (
    RedirectResponseSchema,
    TOTPConfigurationResponseSchema,
    TOTPRegistrationResponseSchema,
)
from app.infrastructure.config import settings
from app.infrastructure.exceptions import NotFoundError
from app.infrastructure.i18n import N_


class MethodDisabledError(NotFoundError):
    default_message = N_("This second factor method is disabled.")


async def complete_second_factor(
    response: Response,
    request: Request,
    sessions: SessionService,
    session: UserSessionSchema,
    amr: list[str],
    target_url: str | None,
    resolver: CookieResolver,
) -> RedirectResponseSchema:
    """Shared tail of every successful second factor: upgrade, rotate, redirect."""
    upgraded = await sessions.mark_second_factor(session, amr)
    write_session_cookie(response, sessions, upgraded, request)
    return RedirectResponseSchema(
        redirect=redirect_after_authentication(
            safe_target(target_url, resolver), sessions.cookie, resolver
        )
    )


def require_totp_enabled() -> None:
    if settings.totp.disable:
        raise MethodDisabledError


router = APIRouter(
    prefix="/secondfactor/totp",
    tags=["second factor: totp"],
    dependencies=[Depends(require_totp_enabled)],
)


@router.get("")
async def get_totp(
    session: OneFactorSession, totp: TOTPServiceDep
) -> TOTPConfigurationResponseSchema:
    config = await totp.get(session.username)
    return TOTPConfigurationResponseSchema(
        algorithm=config.algorithm, digits=config.digits, period=config.period
    )


@router.post("")
async def sign_totp(
    body: TOTPSignRequestSchema,
    response: Response,
    request: Request,
    session: OneFactorSession,
    totp: TOTPServiceDep,
    sessions: SessionServiceDep,
    resolver: CookieResolverDep,
    context: RequestContext,
) -> RedirectResponseSchema:
    await totp.verify(session, body.token, context)
    return await complete_second_factor(
        response, request, sessions, session, ["otp"], body.target_url, resolver
    )


@router.delete("", status_code=204)
async def delete_totp(session: ElevatedSession, totp: TOTPServiceDep) -> None:
    await totp.delete(session)


@router.put("/register")
async def start_totp_registration(
    session: ElevatedSession, totp: TOTPServiceDep
) -> TOTPRegistrationResponseSchema:
    registration = await totp.start_registration(session)
    return TOTPRegistrationResponseSchema.model_validate(registration.model_dump())


@router.post("/register", status_code=204)
async def finish_totp_registration(
    body: TOTPRegisterFinishRequestSchema,
    session: ElevatedSession,
    totp: TOTPServiceDep,
) -> None:
    await totp.finish_registration(session, body.token)


@router.delete("/register", status_code=204)
async def cancel_totp_registration(
    session: ElevatedSession, totp: TOTPServiceDep
) -> None:
    await totp.cancel_registration(session)

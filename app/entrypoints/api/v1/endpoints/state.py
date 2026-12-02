from __future__ import annotations

from fastapi import APIRouter

from app.entrypoints.api.dependencies import (
    CookieResolverDep,
    CurrentSession,
    ElevationServiceDep,
    OneFactorSession,
    SessionCookie,
    UserServiceDep,
)
from app.entrypoints.api.session_cookie import allow_http_redirects
from app.entrypoints.api.v1.schemas.requests import SafeRedirectionRequestSchema
from app.entrypoints.api.v1.schemas.responses import (
    ConfigurationResponseSchema,
    PasswordPolicyResponseSchema,
    SafeRedirectionResponseSchema,
    StateResponseSchema,
)
from app.infrastructure.config import settings

router = APIRouter(tags=["state"])


@router.get("/state")
async def get_state(
    session: CurrentSession, cookie: SessionCookie, elevation: ElevationServiceDep
) -> StateResponseSchema:
    return StateResponseSchema(
        username=session.username,
        authentication_level=int(session.level),
        default_redirection_url=cookie.default_redirection_url or None,
        elevated=not session.is_anonymous and elevation.state(session).elevated,
    )


@router.get("/configuration")
async def get_configuration(
    session: OneFactorSession, cookie: SessionCookie
) -> ConfigurationResponseSchema:
    backend = settings.authentication_backend
    return ConfigurationResponseSchema(
        available_methods=settings.available_second_factor_methods,
        password_change_disabled=backend.password_change.disable,
        password_reset_disabled=backend.password_reset.disable,
        passkey_login=settings.webauthn.enable_passkey_login
        and not settings.webauthn.disable,
        remember_me=cookie.remember_me_enabled,
        theme=settings.theme,
    )


@router.get("/configuration/password-policy")
async def get_password_policy(users: UserServiceDep) -> PasswordPolicyResponseSchema:
    return PasswordPolicyResponseSchema.model_validate(
        users.password_policy().model_dump()
    )


@router.post("/checks/safe-redirection")
async def check_safe_redirection(
    body: SafeRedirectionRequestSchema,
    session: OneFactorSession,
    resolver: CookieResolverDep,
) -> SafeRedirectionResponseSchema:
    return SafeRedirectionResponseSchema(
        ok=resolver.is_safe_redirection(body.uri, allow_http=allow_http_redirects())
    )

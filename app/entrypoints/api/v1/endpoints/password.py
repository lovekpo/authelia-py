from __future__ import annotations

from fastapi import APIRouter, Response

from app.domain.notification.services.notification_service import (
    DETAIL_IP,
    EVENT_PASSWORD_CHANGED,
)
from app.domain.user.schemas.user import UserDetailsSchema
from app.entrypoints.api.dependencies import (
    ElevatedSession,
    NotificationServiceDep,
    PasswordResetServiceDep,
    PortalURL,
    RequestContext,
    SessionServiceDep,
    UserServiceDep,
)
from app.entrypoints.api.v1.schemas.requests import (
    ChangePasswordRequestSchema,
    ResetPasswordFinishRequestSchema,
    ResetPasswordRevokeRequestSchema,
    ResetPasswordStartRequestSchema,
)
from app.infrastructure.config import settings
from app.infrastructure.exceptions import ForbiddenError
from app.infrastructure.i18n import N_

router = APIRouter(tags=["password"])


class PasswordResetDisabledError(ForbiddenError):
    default_message = N_("Password reset is disabled.")


class PasswordChangeDisabledError(ForbiddenError):
    default_message = N_("Password change is disabled.")


def _ensure_reset_enabled() -> None:
    if settings.authentication_backend.password_reset.disable:
        raise PasswordResetDisabledError


@router.post("/reset-password/identity/start", status_code=204)
async def reset_password_start(
    body: ResetPasswordStartRequestSchema,
    service: PasswordResetServiceDep,
    portal: PortalURL,
    context: RequestContext,
) -> None:
    """Always 204 — the response never reveals whether the user exists."""
    _ensure_reset_enabled()
    await service.start(body.username, portal, context)


@router.post("/reset-password", status_code=204)
async def reset_password_finish(
    body: ResetPasswordFinishRequestSchema,
    service: PasswordResetServiceDep,
    sessions: SessionServiceDep,
    context: RequestContext,
) -> None:
    _ensure_reset_enabled()
    username = await service.complete(body.token, body.password, context)
    await sessions.destroy_all_for_user(username, keep=None)


@router.delete("/reset-password", status_code=204)
async def reset_password_revoke(
    body: ResetPasswordRevokeRequestSchema, service: PasswordResetServiceDep
) -> None:
    await service.revoke(body.token)


@router.post("/change-password", status_code=204)
async def change_password(
    body: ChangePasswordRequestSchema,
    response: Response,
    session: ElevatedSession,
    users: UserServiceDep,
    sessions: SessionServiceDep,
    notifications: NotificationServiceDep,
    context: RequestContext,
) -> None:
    if settings.authentication_backend.password_change.disable:
        raise PasswordChangeDisabledError
    await users.change_password(session.username, body.old_password, body.new_password)
    # Other browsers lose their sessions; this one stays signed in.
    await sessions.destroy_all_for_user(session.username, keep=session)
    await notifications.send_event(
        UserDetailsSchema(
            username=session.username,
            display_name=session.display_name,
            emails=session.emails,
        ),
        EVENT_PASSWORD_CHANGED,
        {DETAIL_IP: context.remote_ip or "unknown"},
    )

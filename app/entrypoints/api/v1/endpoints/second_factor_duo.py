from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response

from app.entrypoints.api.dependencies import (
    CookieResolverDep,
    DuoServiceDep,
    OneFactorSession,
    RequestContext,
    SessionServiceDep,
)
from app.entrypoints.api.v1.endpoints.second_factor_totp import (
    MethodDisabledError,
    complete_second_factor,
)
from app.entrypoints.api.v1.schemas.requests import (
    DuoDeviceRequestSchema,
    DuoSignRequestSchema,
)
from app.entrypoints.api.v1.schemas.responses import (
    DuoDevicesResponseSchema,
    DuoSignResponseSchema,
)
from app.infrastructure.config import settings


def require_duo_enabled() -> None:
    if not settings.duo_api.enabled:
        raise MethodDisabledError


router = APIRouter(
    prefix="/secondfactor",
    tags=["second factor: duo"],
    dependencies=[Depends(require_duo_enabled)],
)


@router.post("/duo")
async def sign_duo(
    body: DuoSignRequestSchema,
    response: Response,
    request: Request,
    session: OneFactorSession,
    duo: DuoServiceDep,
    sessions: SessionServiceDep,
    resolver: CookieResolverDep,
    context: RequestContext,
) -> DuoSignResponseSchema:
    result = await duo.sign(session, context)
    if result.result != "allow":
        return DuoSignResponseSchema.model_validate(result.model_dump())
    redirect = await complete_second_factor(
        response, request, sessions, session, ["mca"], body.target_url, resolver
    )
    return DuoSignResponseSchema(result="allow", redirect=redirect.redirect)


@router.get("/duo_devices")
async def duo_devices(
    session: OneFactorSession, duo: DuoServiceDep, context: RequestContext
) -> DuoDevicesResponseSchema:
    devices = await duo.devices(session.username, context.remote_ip)
    return DuoDevicesResponseSchema.model_validate(devices.model_dump())


@router.post("/duo_device", status_code=204)
async def select_duo_device(
    body: DuoDeviceRequestSchema,
    session: OneFactorSession,
    duo: DuoServiceDep,
    context: RequestContext,
) -> None:
    await duo.select_device(
        session.username, body.device, body.method, context.remote_ip
    )

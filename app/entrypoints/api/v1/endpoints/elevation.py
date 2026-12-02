from __future__ import annotations

from fastapi import APIRouter

from app.entrypoints.api.dependencies import (
    ElevationServiceDep,
    OneFactorSession,
    PortalURL,
    RequestContext,
)
from app.entrypoints.api.v1.schemas.requests import ElevationFinishRequestSchema
from app.entrypoints.api.v1.schemas.responses import (
    ElevationFinishResponseSchema,
    ElevationStartResponseSchema,
    ElevationStateResponseSchema,
)

router = APIRouter(prefix="/user/session/elevation", tags=["elevation"])


@router.get("")
async def elevation_state(
    session: OneFactorSession, elevation: ElevationServiceDep
) -> ElevationStateResponseSchema:
    return ElevationStateResponseSchema.model_validate(
        elevation.state(session).model_dump()
    )


@router.post("")
async def elevation_start(
    session: OneFactorSession,
    elevation: ElevationServiceDep,
    portal: PortalURL,
    context: RequestContext,
) -> ElevationStartResponseSchema:
    """Email a one-time code to the user."""
    return ElevationStartResponseSchema(
        delete_id=await elevation.start(session, portal, context)
    )


@router.put("")
async def elevation_finish(
    body: ElevationFinishRequestSchema,
    session: OneFactorSession,
    elevation: ElevationServiceDep,
) -> ElevationFinishResponseSchema:
    await elevation.finish(session, body.code)
    return ElevationFinishResponseSchema(elevated_until=session.elevated_until)


@router.delete("/{delete_id}", status_code=204)
async def elevation_revoke(delete_id: str, elevation: ElevationServiceDep) -> None:
    """Revoke an emailed code (link in the email; no session needed)."""
    await elevation.revoke_code(delete_id)

from __future__ import annotations

from fastapi import APIRouter

from app.entrypoints.api.dependencies import (
    InventoryServiceDep,
    OneFactorSession,
    PreferenceServiceDep,
)
from app.entrypoints.api.v1.schemas.requests import PreferredMethodRequestSchema
from app.entrypoints.api.v1.schemas.responses import UserInfoResponseSchema

router = APIRouter(prefix="/user/info", tags=["user"])


@router.get("")
async def user_info(
    session: OneFactorSession, inventory: InventoryServiceDep
) -> UserInfoResponseSchema:
    state = await inventory.inventory(session.username)
    return UserInfoResponseSchema(
        display_name=session.display_name,
        emails=session.emails,
        method=state.method,
        has_totp=state.has_totp,
        has_webauthn=state.has_webauthn,
        has_duo=state.has_duo,
    )


@router.post("/2fa_method", status_code=204)
async def set_preferred_method(
    body: PreferredMethodRequestSchema,
    session: OneFactorSession,
    preferences: PreferenceServiceDep,
) -> None:
    await preferences.set_method(session.username, body.method)

from fastapi import APIRouter

from app.entrypoints.api.v1.endpoints import (
    authz,
    elevation,
    first_factor,
    passkey,
    password,
    second_factor_duo,
    second_factor_totp,
    second_factor_webauthn,
    state,
    user_info,
)

v1_router = APIRouter()
v1_router.include_router(state.router)
v1_router.include_router(first_factor.router)
v1_router.include_router(passkey.router)
v1_router.include_router(password.router)
v1_router.include_router(elevation.router)
v1_router.include_router(user_info.router)
v1_router.include_router(second_factor_totp.router)
v1_router.include_router(second_factor_webauthn.router)
v1_router.include_router(second_factor_duo.router)
v1_router.include_router(authz.router)

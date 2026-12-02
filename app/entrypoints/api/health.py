from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy import text

from app.domain.user.repositories.user_backend import UserBackendError
from app.entrypoints.api.dependencies import DBSession, RedisClient, build_user_backend

router = APIRouter(tags=["health"])


@router.get("/health")
@router.get("/api/health")
async def health(session: DBSession, redis: RedisClient) -> JSONResponse:
    """Component health. Every component is critical for authentication decisions:
    database (regulation, 2FA devices), Redis (sessions) and the user backend.
    Any of them down → 503 so the orchestrator stops routing traffic here.
    """
    components: dict[str, str] = {}
    try:
        await session.execute(text("SELECT 1"))
        components["database"] = "up"
    except Exception:
        components["database"] = "down"
    try:
        await redis.ping()
        components["redis"] = "up"
    except RedisError:
        components["redis"] = "down"
    try:
        await build_user_backend().ping()
        components["authentication_backend"] = "up"
    except UserBackendError:
        components["authentication_backend"] = "down"
    healthy = all(v == "up" for v in components.values())
    return JSONResponse(
        status_code=200 if healthy else 503,
        content={"status": "ok" if healthy else "unhealthy", "components": components},
    )

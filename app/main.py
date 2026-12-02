from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.entrypoints.api.dependencies import build_notifier
from app.entrypoints.api.health import router as health_router
from app.entrypoints.api.oidc.router import oidc_router
from app.entrypoints.api.rate_limit import RateLimitMiddleware
from app.entrypoints.api.v1.router import v1_router
from app.entrypoints.web.router import web_router
from app.infrastructure.config import log_config_sources, settings
from app.infrastructure.database import engine
from app.infrastructure.exceptions import register_exception_handlers
from app.infrastructure.redis import redis_pool
from app.infrastructure.templating import STATIC_DIR

logger = logging.getLogger(__name__)


def _init_sentry() -> None:
    if not settings.sentry_dsn:
        return
    try:
        import sentry_sdk
    except ImportError:  # pragma: no cover - optional extra
        logger.warning(
            "SENTRY_DSN set but sentry-sdk is not installed (extra 'sentry')"
        )
        return
    sentry_sdk.init(dsn=settings.sentry_dsn, environment=settings.app_env)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    if not settings.notifier.disable_startup_check:
        try:
            await build_notifier().check()
        except Exception:
            # A broken notifier only affects password reset / elevation; keep serving.
            logger.error("notifier startup check failed", exc_info=True)
    try:
        yield
    finally:
        await engine.dispose()
        await redis_pool.aclose()


def create_app() -> FastAPI:
    logging.basicConfig(
        level=getattr(logging, settings.log.level.upper()),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # After basicConfig so the config-source records captured at import survive.
    log_config_sources()
    _init_sentry()
    if not settings.session.cookies:
        logger.warning(
            "[config] session.cookies is empty — the portal cannot issue sessions"
        )

    app = FastAPI(
        title="authelia-py",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/api/docs" if settings.app_env != "production" else None,
        openapi_url="/api/openapi.json" if settings.app_env != "production" else None,
        redoc_url=None,
    )
    register_exception_handlers(app)
    app.add_middleware(RateLimitMiddleware)
    app.include_router(health_router)
    app.include_router(v1_router, prefix="/api/v1")
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    # HTML portal last: API routes keep priority.
    app.include_router(oidc_router)
    app.include_router(web_router)
    return app


app = create_app()


def run() -> None:
    """Local development server (``uv run authelia-py serve`` is the CLI equivalent)."""
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.server.host,
        port=settings.server.port,
        reload=settings.app_env == "development",
    )

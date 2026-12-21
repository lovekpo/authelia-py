import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
lazy import uvicorn  # only for run() (local dev); gunicorn workers import it anyway

from app.domain.encryption.repositories.encryption_repository import (
    EncryptionRepository,
)
from app.domain.encryption.services.encryption_service import (
    EncryptionKeyMismatchError,
    EncryptionService,
)
from app.entrypoints.api.dependencies import build_notifier
from app.entrypoints.api.health import router as health_router
from app.entrypoints.api.json_only import JSONOnlyMiddleware
from app.entrypoints.api.oidc.router import oidc_router
from app.entrypoints.api.rate_limit import RateLimitMiddleware
from app.entrypoints.api.v1.router import v1_router
from app.entrypoints.web.router import web_router
from app.infrastructure.config import log_config_sources, settings
from app.infrastructure.crypto import storage_secret
from app.infrastructure.database import AsyncSessionFactory, engine
from app.infrastructure.exceptions import StorageError, register_exception_handlers
from app.infrastructure.i18n import LocaleMiddleware
from app.infrastructure.log import configure_logging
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


async def verify_storage_encryption_key() -> None:
    """Refuse to start with a key that cannot read the stored secrets.

    A database that cannot be reached (or is not migrated yet) is only logged: the
    health check reports it and the next start verifies again.
    """
    async with AsyncSessionFactory() as session:
        service = EncryptionService(EncryptionRepository(session))
        try:
            await service.ensure_key(storage_secret())
        except EncryptionKeyMismatchError:
            logger.critical("storage encryption key check failed", exc_info=True)
            raise
        except StorageError:
            logger.error("could not verify the storage encryption key", exc_info=True)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    await verify_storage_encryption_key()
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
    configure_logging(settings.log)
    # After logging is configured so the records captured at import are not lost.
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
    app.add_middleware(JSONOnlyMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(LocaleMiddleware)  # outermost: every handler sees the locale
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
    uvicorn.run(
        "app.main:app",
        host=settings.server.host,
        port=settings.server.port,
        reload=settings.app_env == "development",
    )

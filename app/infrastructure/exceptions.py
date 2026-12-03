"""Domain error hierarchy and its HTTP mapping.

Domain/infrastructure code raises these plain exceptions; ``register_exception_handlers``
maps them to JSON responses for the ``/api/v1`` surface. Endpoints with their own wire
format (forward-auth, OAuth2/OIDC, HTML pages) catch and translate them locally.

Authentication failures deliberately share one generic message — the reason (unknown
user, wrong password, banned, disabled) only goes to the logs.

Messages are English gettext ids (marked with ``N_``); ``str(exc)`` stays English for the
logs and ``exc.localized()`` translates for the response in the request's locale.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.infrastructure.i18n import N_, gettext

logger = logging.getLogger(__name__)


class AutheliaError(Exception):
    """Base class for domain errors."""

    default_message = N_("Operation failed.")

    def __init__(self, message: str | None = None, **params: object) -> None:
        self.message = message or self.default_message
        self.params = params
        super().__init__(self.message % params if params else self.message)

    def localized(self) -> str:
        """The message in the current request's locale."""
        return gettext(self.message, **self.params)


class NotFoundError(AutheliaError):
    default_message = N_("Not found.")


class ConflictError(AutheliaError):
    default_message = N_("Conflict.")


class ValidationError(AutheliaError):
    """Input failed a domain rule (password policy, unsupported method …)."""


class AuthenticationFailedError(AutheliaError):
    """Credentials rejected. ``reason`` is for logs only and never returned."""

    default_message = N_("Authentication failed. Check your credentials.")

    def __init__(self, reason: str = "invalid_credentials") -> None:
        super().__init__()
        self.reason = reason


class UnauthorizedError(AutheliaError):
    """Caller is not authenticated (or not to the required level)."""

    default_message = N_("Authentication required.")


class ForbiddenError(AutheliaError):
    default_message = N_("Forbidden.")


class ElevationRequiredError(ForbiddenError):
    """A sensitive operation needs an elevated session (email one-time code)."""

    default_message = N_("Elevated session required.")


class StorageError(AutheliaError):
    """A storage backend (DB) failed. Fail closed with 503."""

    default_message = N_("Storage unavailable.")


class ServiceUnavailableError(AutheliaError):
    default_message = N_("Service temporarily unavailable.")


class ExternalServiceError(AutheliaError):
    """An upstream (LDAP, Duo, SMTP) failed."""

    default_message = N_("Upstream service failed.")


def _json(status: int, exc: AutheliaError) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": exc.localized()})


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(NotFoundError)
    async def _not_found(request: Request, exc: NotFoundError) -> JSONResponse:
        return _json(404, exc)

    @app.exception_handler(ConflictError)
    async def _conflict(request: Request, exc: ConflictError) -> JSONResponse:
        return _json(409, exc)

    @app.exception_handler(ValidationError)
    async def _validation(request: Request, exc: ValidationError) -> JSONResponse:
        return _json(400, exc)

    @app.exception_handler(AuthenticationFailedError)
    async def _auth_failed(
        request: Request, exc: AuthenticationFailedError
    ) -> JSONResponse:
        logger.info("authentication failed: %s", exc.reason)
        return _json(401, exc)

    @app.exception_handler(UnauthorizedError)
    async def _unauthorized(request: Request, exc: UnauthorizedError) -> JSONResponse:
        return _json(401, exc)

    @app.exception_handler(ForbiddenError)
    async def _forbidden(request: Request, exc: ForbiddenError) -> JSONResponse:
        return _json(403, exc)

    @app.exception_handler(StorageError)
    async def _storage(request: Request, exc: StorageError) -> JSONResponse:
        cause = exc.__cause__
        # Log only the driver error: str(StatementError) embeds the SQL statement.
        logger.error("storage error: %r", getattr(cause, "orig", cause))
        return JSONResponse(
            status_code=503, content={"detail": gettext(StorageError.default_message)}
        )

    @app.exception_handler(ServiceUnavailableError)
    async def _unavailable(
        request: Request, exc: ServiceUnavailableError
    ) -> JSONResponse:
        return _json(503, exc)

    @app.exception_handler(ExternalServiceError)
    async def _external(request: Request, exc: ExternalServiceError) -> JSONResponse:
        return _json(502, exc)

    @app.exception_handler(RequestValidationError)
    async def _request_validation(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # FastAPI's default 422 echoes the input back — passwords included. Strip it.
        errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": err.get("msg", ""),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})

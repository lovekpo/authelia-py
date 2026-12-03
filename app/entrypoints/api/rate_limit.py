"""Rate-limit middleware: maps (method, path) to a ``server.endpoints.rate_limits`` entry.

Pure ASGI so it can see the final status code: endpoints listed with ``exempt`` statuses
(e.g. a successful token request) give their quota back, so only failures count.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from redis.asyncio import Redis
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.domain.ratelimit.repositories.rate_limit_repository import (
    RateLimitRepository,
)
from app.domain.ratelimit.schemas.rate_limit import RateLimitDecisionSchema
from app.domain.ratelimit.services.rate_limit_service import RateLimitService
from app.entrypoints.api.dependencies import client_ip
from app.infrastructure.config import settings
from app.infrastructure.redis import redis_pool


@dataclass(frozen=True)
class _Route:
    name: str
    kind: str  # "api" | "oidc" | "html"
    exempt: frozenset[int] = field(default_factory=frozenset)


_OK = frozenset({200})

_ROUTES: dict[tuple[str, str], _Route] = {
    ("GET", "/health"): _Route("health", "api"),
    ("GET", "/api/health"): _Route("health", "api"),
    ("POST", "/api/v1/reset-password/identity/start"): _Route(
        "reset_password_start", "api"
    ),
    ("POST", "/reset-password/start"): _Route("reset_password_start", "html"),
    ("POST", "/api/v1/reset-password"): _Route("reset_password_finish", "api"),
    ("DELETE", "/api/v1/reset-password"): _Route("reset_password_finish", "api"),
    ("GET", "/reset-password/finish"): _Route("reset_password_finish", "html"),
    ("POST", "/reset-password/finish"): _Route("reset_password_finish", "html"),
    ("GET", "/reset-password/revoke"): _Route("reset_password_finish", "html"),
    ("POST", "/reset-password/revoke"): _Route("reset_password_finish", "html"),
    ("POST", "/api/v1/secondfactor/totp"): _Route("second_factor_totp", "api"),
    ("POST", "/api/v1/secondfactor/duo"): _Route("second_factor_duo", "api"),
    ("POST", "/api/v1/user/session/elevation"): _Route(
        "session_elevation_start", "api"
    ),
    ("PUT", "/api/v1/user/session/elevation"): _Route(
        "session_elevation_finish", "api"
    ),
    ("POST", "/api/oidc/token"): _Route("openid_connect_token", "oidc", _OK),
    ("GET", "/api/oidc/userinfo"): _Route("openid_connect_userinfo", "oidc", _OK),
    ("POST", "/api/oidc/userinfo"): _Route("openid_connect_userinfo", "oidc", _OK),
    ("POST", "/api/oidc/introspection"): _Route("openid_connect_introspection", "oidc"),
    ("POST", "/api/oidc/revocation"): _Route("openid_connect_revocation", "oidc", _OK),
    ("POST", "/api/oidc/pushed-authorization-request"): _Route(
        "openid_connect_pushed_authorization", "oidc"
    ),
}

_BODIES = {
    "api": (
        "application/json",
        json.dumps({"detail": "Too many requests. Please try again later."}),
    ),
    "oidc": (
        "application/json",
        json.dumps(
            {
                "error": "temporarily_unavailable",
                "error_description": "Too many requests. The endpoint is temporarily "
                "unavailable. Try again later.",
            }
        ),
    ),
    "html": ("text/plain; charset=utf-8", "Too many requests. Please try again later."),
}


def _service(redis: Redis) -> RateLimitService:
    return RateLimitService(RateLimitRepository(redis, settings.session.key_prefix))


async def _too_many(send: Send, kind: str, retry_after: int) -> None:
    content_type, body = _BODIES[kind]
    payload = body.encode()
    await send(
        {
            "type": "http.response.start",
            "status": 429,
            "headers": [
                (b"content-type", content_type.encode()),
                (b"content-length", str(len(payload)).encode()),
                (b"retry-after", str(retry_after).encode()),
                (b"cache-control", b"no-store"),
                (b"pragma", b"no-cache"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})


class RateLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        route = _ROUTES.get((scope["method"], scope["path"].rstrip("/") or "/"))
        if route is None:
            await self.app(scope, receive, send)
            return
        config = settings.server.endpoints.rate_limits.get(route.name)
        ip = client_ip(Request(scope))
        async with Redis(connection_pool=redis_pool) as redis:
            decision = await _service(redis).acquire(route.name, config, ip)
        if not decision.allowed:
            await _too_many(send, route.kind, decision.retry_after)
            return

        status: list[int] = []

        async def capture(message: Message) -> None:
            if message["type"] == "http.response.start":
                status.append(message["status"])
            await send(message)

        await self.app(scope, receive, capture)
        if status and status[0] in route.exempt:
            await self._release(decision)

    @staticmethod
    async def _release(decision: RateLimitDecisionSchema) -> None:
        async with Redis(connection_pool=redis_pool) as redis:
            await _service(redis).release(decision)

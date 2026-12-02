"""Shared Redis connection pool (sessions, WebAuthn challenges, rate counters).

``REDIS_URL=memory://`` swaps in an in-process fakeredis server for local development
(single process only — sessions are lost on restart). Requires the ``memory`` extra.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

from redis.asyncio import ConnectionPool, Redis

from app.infrastructure.config import settings

# redis-py defaults to no timeout: a hung (not dead) Redis would block requests
# forever and fill the pool. Bound every call.
REDIS_CONNECT_TIMEOUT_SECONDS = 2.0
REDIS_SOCKET_TIMEOUT_SECONDS = 3.0


def _build_pool() -> ConnectionPool:
    if settings.redis_url.startswith("memory://"):
        try:
            import fakeredis
        except ImportError as exc:  # pragma: no cover - configuration error
            raise RuntimeError(
                "REDIS_URL=memory:// requires the 'memory' extra (fakeredis)"
            ) from exc
        server = fakeredis.FakeServer()
        return ConnectionPool(
            server=server,
            connection_class=fakeredis.FakeAsyncConnection,
            decode_responses=True,
        )
    return ConnectionPool.from_url(
        settings.redis_url,
        max_connections=100,
        decode_responses=True,
        socket_connect_timeout=REDIS_CONNECT_TIMEOUT_SECONDS,
        socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
    )


redis_pool = _build_pool()


async def get_redis() -> AsyncGenerator[Redis]:
    """FastAPI dependency: a client borrowing from the shared pool."""
    async with Redis(connection_pool=redis_pool) as client:
        yield client

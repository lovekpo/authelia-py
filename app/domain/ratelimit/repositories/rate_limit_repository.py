"""Redis fixed-window counters for per-client request limits.

Key: ``{prefix}:ratelimit:{endpoint}:{bucket}:{period}:{client}``. Each counter is
created with the window as its TTL (``SET … NX PX``) and only ever incremented, so a
window cannot be extended by further requests.
"""

from __future__ import annotations

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.domain.ratelimit.schemas.rate_limit import RateLimitWindowSchema


class RateLimitStoreUnavailableError(Exception):
    """Redis could not be reached; callers decide whether to fail open."""


class RateLimitRepository:
    def __init__(self, redis: Redis, prefix: str) -> None:
        self._redis = redis
        self._prefix = prefix

    def key(self, *parts: str) -> str:
        return ":".join((self._prefix, "ratelimit", *parts))

    async def increment(
        self, windows: list[RateLimitWindowSchema]
    ) -> list[tuple[int, int]]:
        """Count one request in every window → ``[(count, ttl_ms), …]``."""
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                for window in windows:
                    pipe.set(window.key, 0, px=window.period_seconds * 1000, nx=True)
                    pipe.incr(window.key)
                    pipe.pttl(window.key)
                results = await pipe.execute()
        except RedisError as exc:
            raise RateLimitStoreUnavailableError(str(exc)) from exc
        return [
            (int(results[i + 1]), int(results[i + 2]))
            for i in range(0, len(results), 3)
        ]

    async def decrement(self, windows: list[RateLimitWindowSchema]) -> None:
        """Give back one request. ``SET NX PX`` first so a counter that expired
        meanwhile is recreated with a TTL instead of lingering forever at -1."""
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                for window in windows:
                    pipe.set(window.key, 0, px=window.period_seconds * 1000, nx=True)
                    pipe.decr(window.key)
                await pipe.execute()
        except RedisError as exc:
            raise RateLimitStoreUnavailableError(str(exc)) from exc

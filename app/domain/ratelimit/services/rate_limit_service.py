"""Per-client-IP rate limiting of sensitive endpoints.

Every configured bucket is a fixed window; a request is refused (``allowed=False``) when
it would exceed any of them, and refused requests do not consume quota. IPv6 clients
are grouped by ``ipv6_mask`` (a /64 usually belongs to one client).

Rate limiting is a safety net next to regulation, so an unreachable Redis fails open
(logged) instead of taking the endpoints down.
"""

from __future__ import annotations

import ipaddress
import logging
import math

from app.domain.ratelimit.repositories.rate_limit_repository import (
    RateLimitRepository,
    RateLimitStoreUnavailableError,
)
from app.domain.ratelimit.schemas.rate_limit import (
    RateLimitDecisionSchema,
    RateLimitWindowSchema,
)
from app.infrastructure.config import EndpointRateLimitConfig

logger = logging.getLogger(__name__)

_ALLOW = RateLimitDecisionSchema(allowed=True)


def client_key(ip: str, ipv6_mask: int) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if address.version == 6:
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/{ipv6_mask}", strict=False))
    return str(address)


class RateLimitService:
    def __init__(self, repo: RateLimitRepository) -> None:
        self._repo = repo

    async def acquire(
        self, endpoint: str, config: EndpointRateLimitConfig, ip: str | None
    ) -> RateLimitDecisionSchema:
        if not config.enable or not config.buckets or not ip:
            return _ALLOW
        client = client_key(ip, config.ipv6_mask)
        windows = []
        for index, bucket in enumerate(config.buckets):
            period = max(1, int(bucket.period.total_seconds()))
            windows.append(
                RateLimitWindowSchema(
                    key=self._repo.key(endpoint, str(index), str(period), client),
                    period_seconds=period,
                    requests=bucket.requests,
                )
            )
        try:
            counts = await self._repo.increment(windows)
            exceeded = [
                ttl_ms
                for window, (count, ttl_ms) in zip(windows, counts, strict=True)
                if count > window.requests
            ]
            if not exceeded:
                return RateLimitDecisionSchema(allowed=True, windows=windows)
            await self._repo.decrement(windows)
        except RateLimitStoreUnavailableError:
            logger.warning("rate limit store unavailable; allowing %s", endpoint)
            return _ALLOW
        retry_after = max(1, math.ceil(max(exceeded) / 1000))
        logger.warning(
            "rate limit exceeded: endpoint=%s client=%s retry_after=%ss",
            endpoint,
            client,
            retry_after,
        )
        return RateLimitDecisionSchema(allowed=False, retry_after=retry_after)

    async def release(self, decision: RateLimitDecisionSchema) -> None:
        """Return the quota of a request whose response is exempt (e.g. a 200 token)."""
        if not decision.windows:
            return
        try:
            await self._repo.decrement(decision.windows)
        except RateLimitStoreUnavailableError:
            logger.warning("rate limit store unavailable; could not release quota")

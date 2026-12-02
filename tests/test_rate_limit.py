from __future__ import annotations

import base64
from datetime import timedelta
from unittest.mock import AsyncMock

import pytest
from httpx import AsyncClient

from app.domain.ratelimit.repositories.rate_limit_repository import (
    RateLimitStoreUnavailableError,
)
from app.domain.ratelimit.services.rate_limit_service import (
    RateLimitService,
    client_key,
)
from app.infrastructure.config import (
    EndpointRateLimitConfig,
    RateLimitBucketConfig,
    settings,
)

RESET_START = "/api/v1/reset-password/identity/start"


def _limit(requests: int, seconds: int = 60) -> EndpointRateLimitConfig:
    return EndpointRateLimitConfig(
        buckets=[
            RateLimitBucketConfig(period=timedelta(seconds=seconds), requests=requests)
        ]
    )


def _basic(client_id: str, secret: str) -> dict[str, str]:
    raw = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


async def test_default_reset_password_start_limit(client: AsyncClient) -> None:
    # Default: 5 requests per 10 minutes.
    for _ in range(5):
        resp = await client.post(RESET_START, json={"username": "ghost"})
        assert resp.status_code == 204
    limited = await client.post(RESET_START, json={"username": "ghost"})
    assert limited.status_code == 429
    assert limited.json() == {"detail": "Too many requests. Please try again later."}
    assert 0 < int(limited.headers["retry-after"]) <= 600
    assert limited.headers["cache-control"] == "no-store"


async def test_limit_is_per_client_ip(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = settings.server.endpoints.rate_limits
    monkeypatch.setattr(limits, "reset_password_start", _limit(1))
    # The peer (127.0.0.1) is a trusted proxy, so X-Forwarded-For names the client.
    first = {"X-Forwarded-For": "203.0.113.1"}
    second = {"X-Forwarded-For": "203.0.113.2"}
    assert (
        await client.post(RESET_START, json={"username": "x"}, headers=first)
    ).status_code == 204
    assert (
        await client.post(RESET_START, json={"username": "x"}, headers=first)
    ).status_code == 429
    assert (
        await client.post(RESET_START, json={"username": "x"}, headers=second)
    ).status_code == 204


async def test_refused_requests_do_not_consume_quota(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = settings.server.endpoints.rate_limits
    # Two windows: 2/minute and 3/hour. Refusals by the first must not eat the second.
    monkeypatch.setattr(
        limits,
        "reset_password_start",
        EndpointRateLimitConfig(
            buckets=[
                RateLimitBucketConfig(period=timedelta(minutes=1), requests=2),
                RateLimitBucketConfig(period=timedelta(hours=1), requests=3),
            ]
        ),
    )
    statuses = [
        (await client.post(RESET_START, json={"username": "x"})).status_code
        for _ in range(5)
    ]
    assert statuses == [204, 204, 429, 429, 429]


async def test_disabled_limit(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = settings.server.endpoints.rate_limits
    config = _limit(1)
    config.enable = False
    monkeypatch.setattr(limits, "reset_password_start", config)
    for _ in range(3):
        assert (
            await client.post(RESET_START, json={"username": "x"})
        ).status_code == 204


async def test_oidc_token_counts_only_failures(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = settings.server.endpoints.rate_limits
    monkeypatch.setattr(limits, "openid_connect_token", _limit(2))
    data = {"grant_type": "client_credentials", "scope": "read"}
    for _ in range(4):  # successful requests are exempt
        ok = await client.post(
            "/api/oidc/token", data=data, headers=_basic("machine", "machine-secret")
        )
        assert ok.status_code == 200
    for _ in range(2):
        bad = await client.post(
            "/api/oidc/token", data=data, headers=_basic("machine", "wrong")
        )
        assert bad.status_code == 401
    limited = await client.post(
        "/api/oidc/token", data=data, headers=_basic("machine", "machine-secret")
    )
    assert limited.status_code == 429
    assert limited.json()["error"] == "temporarily_unavailable"


async def test_html_form_limit(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    limits = settings.server.endpoints.rate_limits
    monkeypatch.setattr(limits, "reset_password_finish", _limit(1))
    assert (await client.get("/reset-password/finish?token=x")).status_code != 429
    limited = await client.get("/reset-password/finish?token=y")
    assert limited.status_code == 429
    assert limited.headers["content-type"].startswith("text/plain")


def test_elevation_defaults_scale_with_lifespans() -> None:
    elevated = settings.identity_validation.elevated_session
    limits = settings.server.endpoints.rate_limits
    start = limits.session_elevation_start.buckets
    finish = limits.session_elevation_finish.buckets
    assert [b.period for b in start] == [elevated.code_lifespan * n for n in (1, 2, 12)]
    assert [b.period for b in finish] == [
        elevated.elevation_lifespan * n for n in (1, 2, 6)
    ]


@pytest.mark.parametrize(
    ("ip", "mask", "expected"),
    [
        ("203.0.113.7", 64, "203.0.113.7"),
        ("2001:db8:1:2:3:4:5:6", 64, "2001:db8:1:2::/64"),
        ("2001:db8:1:2:3:4:5:6", 48, "2001:db8:1::/48"),
        ("::ffff:203.0.113.7", 64, "203.0.113.7"),
    ],
)
def test_client_key(ip: str, mask: int, expected: str) -> None:
    assert client_key(ip, mask) == expected


async def test_store_outage_fails_open() -> None:
    repo = AsyncMock()
    repo.key = lambda *parts: ":".join(parts)
    repo.increment.side_effect = RateLimitStoreUnavailableError("down")
    decision = await RateLimitService(repo).acquire("x", _limit(1), "203.0.113.1")
    assert decision.allowed

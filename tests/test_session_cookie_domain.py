"""Session cookies for single-label hosts and IP addresses (local development)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from httpx import AsyncClient

from app.entrypoints.api.dependencies import get_cookie_resolver
from app.entrypoints.api.session_cookie import cookie_domain_attribute
from app.infrastructure.config import SessionCookieConfig, settings


@pytest.mark.parametrize(
    ("domain", "attribute"),
    [
        ("example.com", "example.com"),
        ("auth.example.com", "auth.example.com"),
        ("localhost", None),
        ("127.0.0.1", None),
        ("::1", None),
    ],
)
def test_cookie_domain_attribute(domain: str, attribute: str | None) -> None:
    assert cookie_domain_attribute(domain) == attribute


@pytest.fixture
def localhost_cookie(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    cookies = [
        *settings.session.cookies,
        SessionCookieConfig(domain="localhost", authelia_url="http://localhost:9091"),
    ]
    monkeypatch.setattr(settings.session, "cookies", cookies)
    get_cookie_resolver.cache_clear()
    yield
    get_cookie_resolver.cache_clear()


async def test_portal_on_localhost(client: AsyncClient, localhost_cookie: None) -> None:
    client.base_url = "http://localhost:9091"
    assert (await client.get("/")).status_code == 200
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "john", "password": "password"}
    )
    assert resp.status_code == 200
    cookie = resp.headers["set-cookie"].lower()
    assert cookie.startswith("authelia_session=")
    assert "domain=" not in cookie  # host-only: browsers drop Domain=localhost
    assert "secure" not in cookie  # plain http in development
    assert (await client.get("/authenticated")).status_code == 200


async def test_unknown_host_is_still_refused(client: AsyncClient) -> None:
    client.base_url = "http://localhost:9091"
    resp = await client.get("/")
    assert resp.status_code == 400

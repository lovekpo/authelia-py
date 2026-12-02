from __future__ import annotations

from httpx import AsyncClient

from tests.conftest import login
from tests.test_totp import register_totp


async def test_requires_login(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/user/info")).status_code == 401


async def test_user_info_defaults(client: AsyncClient) -> None:
    await login(client)
    body = (await client.get("/api/v1/user/info")).json()
    assert body == {
        "display_name": "John Doe",
        "emails": ["john@example.com"],
        "method": "totp",
        "has_totp": False,
        "has_webauthn": False,
        "has_duo": False,
    }


async def test_preferred_method(client: AsyncClient) -> None:
    await login(client)
    resp = await client.post(
        "/api/v1/user/info/2fa_method", json={"method": "webauthn"}
    )
    assert resp.status_code == 204
    assert (await client.get("/api/v1/user/info")).json()["method"] == "webauthn"
    # Duo is not configured in tests → rejected.
    resp = await client.post(
        "/api/v1/user/info/2fa_method", json={"method": "mobile_push"}
    )
    assert resp.status_code == 400


async def test_configured_method_is_offered(client: AsyncClient) -> None:
    await login(client)
    await register_totp(client)
    body = (await client.get("/api/v1/user/info")).json()
    assert body["has_totp"] is True
    assert body["method"] == "totp"

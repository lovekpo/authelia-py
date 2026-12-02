from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.infrastructure.config import RegulationConfig, settings
from tests.conftest import login


async def test_health(client: AsyncClient) -> None:
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["components"] == {
        "database": "up",
        "redis": "up",
        "authentication_backend": "up",
    }


async def test_state_anonymous(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/state")
    assert resp.status_code == 200
    assert resp.json()["authentication_level"] == 0
    assert resp.json()["username"] == ""


async def test_login_sets_cookie_and_state(client: AsyncClient) -> None:
    body = await login(client)
    assert body["redirect"] is None  # 2FA methods are available → stay on the portal
    assert "authelia_session" in client.cookies
    state = (await client.get("/api/v1/state")).json()
    assert state["username"] == "john"
    assert state["authentication_level"] == 1


async def test_login_redirects_to_one_factor_target(client: AsyncClient) -> None:
    body = await login(client, target_url="https://singlefactor.example.com/x")
    assert body["redirect"] == "https://singlefactor.example.com/x"


async def test_login_does_not_redirect_to_two_factor_target(
    client: AsyncClient,
) -> None:
    body = await login(client, target_url="https://secure.example.com/")
    assert body["redirect"] is None


async def test_login_ignores_unsafe_target(client: AsyncClient) -> None:
    body = await login(client, target_url="https://evil.com/")
    # one-factor completed; falls back to the default redirection url only when 2FA is
    # not needed — here 2FA is offered so the portal stays.
    assert body["redirect"] is None


async def test_wrong_password_is_generic_401(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "john", "password": "nope"}
    )
    assert resp.status_code == 401
    unknown = await client.post(
        "/api/v1/firstfactor", json={"username": "ghost", "password": "nope"}
    )
    assert unknown.status_code == 401
    assert resp.json() == unknown.json()


async def test_disabled_user_cannot_login(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "disabled", "password": "password"}
    )
    assert resp.status_code == 401


async def test_regulation_bans_after_max_retries(client: AsyncClient) -> None:
    for _ in range(3):
        resp = await client.post(
            "/api/v1/firstfactor", json={"username": "harry", "password": "bad"}
        )
        assert resp.status_code == 401
    # Correct password is refused while banned.
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "harry", "password": "password"}
    )
    assert resp.status_code == 401


async def _attempt(client: AsyncClient, username: str, password: str, ip: str) -> int:
    resp = await client.post(
        "/api/v1/firstfactor",
        json={"username": username, "password": password},
        headers={"X-Forwarded-For": ip},
    )
    return resp.status_code


async def test_regulation_ip_mode_bans_the_address(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.regulation, "modes", ["ip"])
    attacker, other = "203.0.113.10", "203.0.113.20"
    # One address walking through usernames: each user only fails once.
    for user in ("harry", "bob", "john"):
        assert await _attempt(client, user, "bad", attacker) == 401
    # The address is banned, even with valid credentials for a fresh username…
    assert await _attempt(client, "harry", "password", attacker) == 401
    # …while the users themselves are not banned elsewhere.
    assert await _attempt(client, "harry", "password", other) == 200


async def test_regulation_user_mode_ignores_spread_attempts(
    client: AsyncClient,
) -> None:
    assert settings.regulation.modes == ["user"]
    for user in ("harry", "bob", "john"):
        assert await _attempt(client, user, "bad", "203.0.113.10") == 401
    assert await _attempt(client, "harry", "password", "203.0.113.10") == 200


async def test_regulation_both_modes(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.regulation, "modes", ["user", "ip"])
    # The user is banned via several addresses (user mode)…
    for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
        assert await _attempt(client, "harry", "bad", ip) == 401
    assert await _attempt(client, "harry", "password", "203.0.113.4") == 401
    # …and an address via several users (ip mode).
    for user in ("bob", "john", "disabled"):
        assert await _attempt(client, user, "bad", "198.51.100.1") == 401
    assert await _attempt(client, "bob", "password", "198.51.100.1") == 401
    assert await _attempt(client, "bob", "password", "198.51.100.2") == 200


def test_regulation_modes_validation() -> None:
    assert RegulationConfig(modes=["ip", "ip", "user"]).modes == ["ip", "user"]
    with pytest.raises(ValueError):
        RegulationConfig(modes=[])
    with pytest.raises(ValueError):
        RegulationConfig(modes=["device"])


async def test_validation_error_does_not_echo_password(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "", "password": "s3cret-value"}
    )
    assert resp.status_code == 422
    assert "s3cret-value" not in resp.text


async def test_session_id_rotates_on_login(client: AsyncClient) -> None:
    await login(client)
    first = client.cookies.get("authelia_session")
    await login(client, username="harry")
    second = client.cookies.get("authelia_session")
    assert first != second
    state = (await client.get("/api/v1/state")).json()
    assert state["username"] == "harry"


async def test_logout(client: AsyncClient) -> None:
    await login(client)
    resp = await client.post(
        "/api/v1/logout", json={"target_url": "https://home.example.com/"}
    )
    assert resp.status_code == 200
    assert resp.json()["safe_target_url"] is True
    state = (await client.get("/api/v1/state")).json()
    assert state["authentication_level"] == 0


async def test_configuration_requires_login(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/configuration")).status_code == 401
    await login(client)
    body = (await client.get("/api/v1/configuration")).json()
    assert "totp" in body["available_methods"]


async def test_password_policy(client: AsyncClient) -> None:
    body = (await client.get("/api/v1/configuration/password-policy")).json()
    assert body["mode"] == "standard"
    assert body["min_length"] == 8


async def test_unconfigured_host_is_rejected(client: AsyncClient) -> None:
    resp = await client.get("/api/v1/state", headers={"Host": "auth.other.org"})
    assert resp.status_code == 400

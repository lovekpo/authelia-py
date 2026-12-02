from __future__ import annotations

import re
import time

import pyotp
from httpx import AsyncClient

from tests.conftest import login, read_notifications


async def elevate(client: AsyncClient) -> None:
    """Complete the emailed one-time-code elevation for the logged-in user."""
    resp = await client.post("/api/v1/user/session/elevation")
    assert resp.status_code == 200, resp.text
    match = re.findall(r"\n    ([A-Z0-9]{6,20})\n", read_notifications())
    assert match, read_notifications()
    resp = await client.put("/api/v1/user/session/elevation", json={"code": match[-1]})
    assert resp.status_code == 200, resp.text


async def register_totp(client: AsyncClient) -> pyotp.TOTP:
    await elevate(client)
    resp = await client.put("/api/v1/secondfactor/totp/register")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["otpauth_url"].startswith("otpauth://totp/")
    assert body["qr_svg"].startswith("data:image/svg+xml")
    otp = pyotp.TOTP(body["secret"], digits=body["digits"], interval=body["period"])
    resp = await client.post(
        "/api/v1/secondfactor/totp/register", json={"token": otp.now()}
    )
    assert resp.status_code == 204, resp.text
    return otp


async def test_registration_requires_elevation(client: AsyncClient) -> None:
    await login(client)
    resp = await client.put("/api/v1/secondfactor/totp/register")
    assert resp.status_code == 403


async def test_registration_requires_login(client: AsyncClient) -> None:
    assert (await client.put("/api/v1/secondfactor/totp/register")).status_code == 401
    assert (await client.get("/api/v1/secondfactor/totp")).status_code == 401


async def test_register_and_sign(client: AsyncClient) -> None:
    await login(client)
    assert (await client.get("/api/v1/secondfactor/totp")).status_code == 404
    otp = await register_totp(client)
    assert "Second Factor Method Added" in read_notifications()

    config = (await client.get("/api/v1/secondfactor/totp")).json()
    assert config == {"algorithm": "SHA1", "digits": 6, "period": 30}

    # The confirmation step is consumed; sign in with the next window (skew 1).
    token = otp.at(time.time() + 30)
    before = client.cookies.get("authelia_session")
    resp = await client.post(
        "/api/v1/secondfactor/totp",
        json={"token": token, "target_url": "https://secure.example.com/"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["redirect"] == "https://secure.example.com/"
    assert client.cookies.get("authelia_session") != before
    state = (await client.get("/api/v1/state")).json()
    assert state["authentication_level"] == 2

    # Replay of the same code is refused.
    replay = await client.post("/api/v1/secondfactor/totp", json={"token": token})
    assert replay.status_code == 401


async def test_wrong_code(client: AsyncClient) -> None:
    await login(client)
    await register_totp(client)
    resp = await client.post("/api/v1/secondfactor/totp", json={"token": "000000"})
    assert resp.status_code == 401
    state = (await client.get("/api/v1/state")).json()
    assert state["authentication_level"] == 1


async def test_registration_wrong_confirmation_code(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    assert (await client.put("/api/v1/secondfactor/totp/register")).status_code == 200
    resp = await client.post(
        "/api/v1/secondfactor/totp/register", json={"token": "123456"}
    )
    assert resp.status_code == 401
    assert (await client.get("/api/v1/secondfactor/totp")).status_code == 404


async def test_confirm_without_pending_registration(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    resp = await client.post(
        "/api/v1/secondfactor/totp/register", json={"token": "123456"}
    )
    assert resp.status_code == 400


async def test_delete(client: AsyncClient) -> None:
    await login(client)
    await register_totp(client)
    assert (await client.delete("/api/v1/secondfactor/totp")).status_code == 204
    assert (await client.get("/api/v1/secondfactor/totp")).status_code == 404
    assert (await client.delete("/api/v1/secondfactor/totp")).status_code == 404


async def test_sign_without_configuration(client: AsyncClient) -> None:
    await login(client)
    resp = await client.post("/api/v1/secondfactor/totp", json={"token": "123456"})
    assert resp.status_code == 401

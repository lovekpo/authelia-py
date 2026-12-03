from __future__ import annotations

import re

from httpx import AsyncClient

from tests.conftest import login, read_notifications


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "csrf token missing from page"
    return match.group(1)


async def _login_form(client: AsyncClient, **fields: str) -> tuple[int, str, dict]:
    page = await client.get("/")
    data = {"csrf_token": _csrf(page.text), **fields}
    resp = await client.post("/login", data=data)
    return resp.status_code, resp.text, dict(resp.headers)


async def test_login_page_renders(client: AsyncClient) -> None:
    resp = await client.get("/?rd=https://secure.example.com/")
    assert resp.status_code == 200
    assert 'name="username"' in resp.text
    assert 'value="https://secure.example.com/"' in resp.text
    assert "authelia_csrf" in resp.headers.get("set-cookie", "")


async def test_login_form_requires_csrf(client: AsyncClient) -> None:
    await client.get("/")
    resp = await client.post(
        "/login",
        data={"username": "john", "password": "password", "csrf_token": "x" * 40},
    )
    assert resp.status_code == 403


async def test_login_form_success_goes_to_second_factor(client: AsyncClient) -> None:
    status, _, headers = await _login_form(
        client, username="john", password="password", rd="https://secure.example.com/"
    )
    assert status == 303
    assert headers["location"].startswith("/2fa?rd=https")
    page = await client.get(headers["location"])
    assert page.status_code == 200
    assert "Second factor" in page.text


async def test_login_form_one_factor_target_redirects(client: AsyncClient) -> None:
    status, _, headers = await _login_form(
        client,
        username="john",
        password="password",
        rd="https://singlefactor.example.com/a",
    )
    assert status == 303
    assert headers["location"] == "https://singlefactor.example.com/a"


async def test_login_form_wrong_password(client: AsyncClient) -> None:
    status, html, _ = await _login_form(client, username="john", password="wrong")
    assert status == 401
    assert "Authentication failed" in html


async def test_index_redirects_when_authenticated(client: AsyncClient) -> None:
    await login(client)
    resp = await client.get("/")
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/2fa")


async def test_logout_form(client: AsyncClient) -> None:
    await login(client)
    page = await client.get("/logout")
    resp = await client.post("/logout", data={"csrf_token": _csrf(page.text)})
    assert resp.status_code == 303
    state = (await client.get("/api/v1/state")).json()
    assert state["authentication_level"] == 0


async def test_password_reset_flow(client: AsyncClient, users_database) -> None:  # noqa: ANN001
    page = await client.get("/reset-password/start")
    resp = await client.post(
        "/reset-password/start",
        data={"csrf_token": _csrf(page.text), "username": "john"},
    )
    assert resp.status_code == 200
    mail = read_notifications()
    link = re.search(
        r"https://auth\.example\.com(/reset-password/finish\?token=\S+)", mail
    )
    assert link, mail
    finish_page = await client.get(link.group(1))
    assert finish_page.status_code == 200
    token = re.search(r'name="token" value="([^"]+)"', finish_page.text).group(1)

    weak = await client.post(
        "/reset-password/finish",
        data={
            "csrf_token": _csrf(finish_page.text),
            "token": token,
            "password": "short",
            "password_confirm": "short",
        },
    )
    assert weak.status_code == 400  # policy violation does not burn the link

    done = await client.post(
        "/reset-password/finish",
        data={
            "csrf_token": _csrf(finish_page.text),
            "token": token,
            "password": "new-password-1",
            "password_confirm": "new-password-1",
        },
    )
    assert done.status_code == 200
    assert "has been reset" in done.text
    await login(client, password="new-password-1")

    reused = await client.get(link.group(1))
    assert reused.status_code == 403


async def test_password_reset_unknown_user_is_silent(client: AsyncClient) -> None:
    page = await client.get("/reset-password/start")
    resp = await client.post(
        "/reset-password/start",
        data={"csrf_token": _csrf(page.text), "username": "ghost"},
    )
    assert resp.status_code == 200
    assert read_notifications() == ""


async def test_password_reset_revoke(client: AsyncClient) -> None:
    await client.post(
        "/api/v1/reset-password/identity/start", json={"username": "harry"}
    )
    revoke = re.search(
        r"https://auth\.example\.com(/reset-password/revoke\?token=\S+)",
        read_notifications(),
    )
    assert revoke
    # Opening the link (as a mail scanner would) only asks for confirmation.
    page = await client.get(revoke.group(1))
    assert page.status_code == 200
    finish = revoke.group(1).replace("/revoke?", "/finish?")
    assert (await client.get(finish)).status_code == 200

    token = re.search(r'name="token" value="([^"]+)"', page.text).group(1)
    forged = await client.post("/reset-password/revoke", data={"token": token})
    assert forged.status_code == 403  # no CSRF token
    resp = await client.post(
        "/reset-password/revoke",
        data={"csrf_token": _csrf(page.text), "token": token},
    )
    assert "revoked" in resp.text.lower()
    assert (await client.get(finish)).status_code == 403


async def test_one_time_code_revoke_needs_confirmation(client: AsyncClient) -> None:
    await login(client)
    assert (await client.post("/api/v1/user/session/elevation")).status_code == 200
    link = re.search(
        r"https://auth\.example\.com(/revoke/one-time-code\?id=\S+)",
        read_notifications(),
    )
    assert link
    page = await client.get(link.group(1))
    assert page.status_code == 200
    code = re.search(r"^\s{4}(\w+)\s*$", read_notifications(), re.M).group(1)

    code_id = re.search(r'name="id" value="([^"]+)"', page.text).group(1)
    resp = await client.post(
        "/revoke/one-time-code", data={"csrf_token": _csrf(page.text), "id": code_id}
    )
    assert "revoked" in resp.text.lower()
    used = await client.put("/api/v1/user/session/elevation", json={"code": code})
    assert used.status_code == 401


async def test_elevation_and_change_password(client: AsyncClient) -> None:
    await login(client)
    denied = await client.post(
        "/api/v1/change-password",
        json={"old_password": "password", "new_password": "another-password"},
    )
    assert denied.status_code == 403

    started = await client.post("/api/v1/user/session/elevation")
    assert started.status_code == 200
    code = re.search(r"^\s{4}(\w+)\s*$", read_notifications(), re.M).group(1)

    wrong = await client.put(
        "/api/v1/user/session/elevation", json={"code": "WRONGCODE"}
    )
    assert wrong.status_code == 401
    ok = await client.put("/api/v1/user/session/elevation", json={"code": code})
    assert ok.status_code == 200
    assert (await client.get("/api/v1/user/session/elevation")).json()[
        "elevated"
    ] is True

    changed = await client.post(
        "/api/v1/change-password",
        json={"old_password": "password", "new_password": "another-password"},
    )
    assert changed.status_code == 204
    assert "Password Changed" in read_notifications()


async def test_settings_requires_login(client: AsyncClient) -> None:
    resp = await client.get("/settings")
    assert resp.status_code == 303
    await login(client)
    page = await client.get("/settings")
    assert page.status_code == 200
    assert "Security settings" in page.text

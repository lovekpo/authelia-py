"""Account chooser: several signed-in accounts per browser, switching between them."""

from __future__ import annotations

import re
import time

from httpx import AsyncClient

from app.domain.session.schemas.account import RememberedAccountSchema
from app.domain.session.schemas.session import UserSessionSchema
from app.domain.session.services.account_chooser import (
    MAX_ACCOUNTS,
    decode_accounts,
    encode_accounts,
    remember,
)
from app.entrypoints.api.session_cookie import ACCOUNTS_COOKIE_SECURE
from app.infrastructure.clock import utcnow
from tests.test_totp import register_totp

SESSION_COOKIE = "authelia_session"


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "csrf token missing from page"
    return match.group(1)


async def _sign_in(client: AsyncClient, username: str, **form: str) -> None:
    """Sign in through the "use another account" form, as a person would."""
    page = await client.get("/?other=1")
    resp = await client.post(
        "/login",
        data={
            "csrf_token": _csrf(page.text),
            "username": username,
            "password": "password",
            **form,
        },
    )
    assert resp.status_code == 303, resp.text


async def _post(client: AsyncClient, path: str, **form: str):  # noqa: ANN202
    page = await client.get("/?other=1")  # always a form page, whatever the state
    return await client.post(path, data={"csrf_token": _csrf(page.text), **form})


async def _username(client: AsyncClient) -> str:
    state = (await client.get("/api/v1/state")).json()
    return state["username"] if state["authentication_level"] else ""


def _session(username: str, session_id: str) -> UserSessionSchema:
    now = utcnow()
    return UserSessionSchema(
        session_id=session_id,
        cookie_domain="example.com",
        created_at=now,
        last_activity_at=now,
        username=username,
        display_name=username.title(),
        level=1,
    )


# --- list cookie -----------------------------------------------------------------------


def test_list_cookie_round_trips_and_is_opaque() -> None:
    accounts = [
        RememberedAccountSchema(username="john", display_name="John", session_id="s1")
    ]
    value = encode_accounts(accounts)
    assert "john" not in value and "=" not in value
    assert decode_accounts(value) == accounts


def test_list_cookie_rejects_tampering() -> None:
    value = encode_accounts([RememberedAccountSchema(username="john", session_id="s1")])
    flipped = value[:-2] + ("A" if value[-2] != "A" else "B") + value[-1]
    assert decode_accounts(flipped) == []
    assert decode_accounts("not-base64!!") == []
    assert decode_accounts("") == []


def test_remember_moves_account_first_and_caps_the_list() -> None:
    accounts: list[RememberedAccountSchema] = []
    for i in range(MAX_ACCOUNTS + 2):
        accounts = remember(accounts, _session(f"user{i}", f"s{i}"))
    assert len(accounts) == MAX_ACCOUNTS
    assert accounts[0].username == f"user{MAX_ACCOUNTS + 1}"
    accounts = remember(accounts, _session("user5", "rotated"))
    assert accounts[0].username == "user5"
    assert accounts[0].session_id == "rotated"
    assert [a.username for a in accounts].count("user5") == 1


# --- portal ----------------------------------------------------------------------------


async def test_list_cookie_is_portal_host_only(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    cookies = [c for c in client.cookies.jar if c.name == ACCOUNTS_COOKIE_SECURE]
    assert len(cookies) == 1
    cookie = cookies[0]
    assert cookie.domain == "auth.example.com"
    assert not cookie.domain_specified
    assert cookie.secure
    assert cookie.has_nonstandard_attr("HttpOnly")


async def test_switch_between_signed_in_accounts_without_password(
    client: AsyncClient,
) -> None:
    await _sign_in(client, "john")
    john_cookie = client.cookies.get(SESSION_COOKIE)
    await _sign_in(client, "harry")
    assert await _username(client) == "harry"
    assert client.cookies.get(SESSION_COOKIE) != john_cookie

    page = await client.get("/accounts")
    assert page.status_code == 200
    assert page.text.count('action="/accounts/switch"') == 2
    assert "Current" in page.text and "Signed in" in page.text

    resp = await _post(client, "/accounts/switch", username="john")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/2fa"  # default policy: two_factor
    assert client.cookies.get(SESSION_COOKIE) == john_cookie
    assert await _username(client) == "john"

    # Harry's session is still alive in the background.
    resp = await _post(client, "/accounts/switch", username="harry")
    assert await _username(client) == "harry"


async def test_anonymous_browser_with_accounts_sees_the_chooser(
    client: AsyncClient,
) -> None:
    await _sign_in(client, "john")
    await _post(client, "/logout")
    page = await client.get("/?rd=https://secure.example.com/")
    assert "Choose an account" in page.text
    assert 'name="password"' not in page.text
    assert "Signed out" in page.text
    assert "other=1" in page.text


async def test_signed_out_account_asks_for_the_password(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    old_session = client.cookies.get(SESSION_COOKIE)
    await _post(client, "/logout")
    resp = await _post(client, "/accounts/switch", username="john")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/?other=1&u=john"
    page = await client.get(resp.headers["location"])
    assert 'name="password"' in page.text
    assert 'value="john"' in page.text
    # The destroyed session cannot come back through the chooser.
    client.cookies.set(SESSION_COOKIE, old_session, domain="example.com")
    assert await _username(client) == ""


async def test_switch_keeps_second_factor_requirement(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    await _sign_in(client, "harry")
    resp = await _post(
        client, "/accounts/switch", username="john", rd="https://secure.example.com/"
    )
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/2fa?rd=https")


async def test_switch_to_unlisted_account_is_a_plain_sign_in(
    client: AsyncClient,
) -> None:
    await _sign_in(client, "john")
    resp = await _post(client, "/accounts/switch", username="bob")
    assert resp.headers["location"] == "/?other=1"
    assert await _username(client) == "john"


async def test_switch_requires_csrf(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    await _sign_in(client, "harry")
    resp = await client.post(
        "/accounts/switch", data={"csrf_token": "x" * 40, "username": "john"}
    )
    assert resp.status_code == 403
    assert await _username(client) == "harry"


async def test_forged_list_cookie_is_ignored(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    client.cookies.set(ACCOUNTS_COOKIE_SECURE, "AAAA" * 20, domain="auth.example.com")
    resp = await _post(client, "/accounts/switch", username="john")
    assert resp.headers["location"] == "/?other=1"


async def test_remove_signs_out_and_forgets(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    john_cookie = client.cookies.get(SESSION_COOKIE)
    await _sign_in(client, "harry")
    resp = await _post(client, "/accounts/remove", username="john")
    assert resp.status_code == 303
    assert await _username(client) == "harry"  # removing another account
    page = await client.get("/accounts")
    assert page.text.count('action="/accounts/switch"') == 1
    client.cookies.set(SESSION_COOKIE, john_cookie, domain="example.com")
    assert await _username(client) == ""  # John's session is gone


async def test_remove_current_account(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    await _post(client, "/accounts/remove", username="john")
    assert await _username(client) == ""
    page = await client.get("/")
    assert 'name="password"' in page.text  # nothing left to choose


async def test_logout_all_signs_out_every_account(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    john_cookie = client.cookies.get(SESSION_COOKIE)
    await _sign_in(client, "harry")
    page = await client.get("/logout")
    assert "Sign out of all accounts" in page.text
    resp = await client.post(
        "/logout", data={"csrf_token": _csrf(page.text), "all": "true"}
    )
    assert resp.status_code == 303
    assert await _username(client) == ""
    client.cookies.set(SESSION_COOKIE, john_cookie, domain="example.com")
    assert await _username(client) == ""
    page = await client.get("/")
    assert page.text.count("Signed out") == 2


async def test_logout_keeps_other_accounts_signed_in(client: AsyncClient) -> None:
    await _sign_in(client, "john")
    await _sign_in(client, "harry")
    await _post(client, "/logout")
    assert await _username(client) == ""
    resp = await _post(client, "/accounts/switch", username="john")
    assert resp.headers["location"] == "/2fa"  # default policy: two_factor
    assert await _username(client) == "john"


async def test_api_login_is_listed_too(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/firstfactor", json={"username": "john", "password": "password"}
    )
    assert resp.status_code == 200
    page = await client.get("/")
    assert resp.status_code == 200
    assert page.status_code == 303  # signed in → onward
    page = await client.get("/accounts")
    assert "Current" in page.text


async def test_second_factor_rotation_keeps_the_entry_live(
    client: AsyncClient,
) -> None:
    await _sign_in(client, "john")
    otp = await register_totp(client)
    resp = await client.post(
        "/api/v1/secondfactor/totp", json={"token": otp.at(time.time() + 30)}
    )
    assert resp.status_code == 200, resp.text
    await _sign_in(client, "harry")
    resp = await _post(client, "/accounts/switch", username="john")
    assert resp.headers["location"] == "/authenticated"  # back at two factors
    state = (await client.get("/api/v1/state")).json()
    assert (state["username"], state["authentication_level"]) == ("john", 2)

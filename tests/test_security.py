"""Regression tests for the security review (open redirect, host-derived issuer,
CSRF cookie tossing, non-JSON API calls, reset-start timing, redirect_uri schemes)."""

from __future__ import annotations

import asyncio
import time

import pytest
from httpx import AsyncClient
from pydantic import ValidationError

import app.domain.identity.services.password_reset_service as reset_module
from app.domain.notification.services.notification_service import NotificationService
from app.domain.session.services.cookie_resolver import CookieResolver
from app.infrastructure.config import OIDCClientConfig, settings
from tests.conftest import login, read_notifications

# --- open redirect ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.com\\.example.com/",  # browsers: https://evil.com/.example.com
        "https://evil.com\\@secure.example.com/",
        "https://evil.com%2f.example.com/",
        "https://evil.com%5c.example.com/",
        "https://evil.com;.example.com/",
        "https://evil.com\t.example.com/",
        "https://evil.com\n.example.com/",
        " https://secure.example.com/",
        "https://user@secure.example.com/",
        "https://secure.example.com:99999/",
        "https://example.com.evil.com/",
        "//secure.example.com/",
        "javascript://secure.example.com/%0aalert(1)",
    ],
)
def test_unsafe_redirection_targets(url: str) -> None:
    assert not CookieResolver(settings.session).is_safe_redirection(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://secure.example.com/a?b=c#d",
        "https://example.com/",
        "https://Secure.Example.com:8443/path",
    ],
)
def test_safe_redirection_targets(url: str) -> None:
    assert CookieResolver(settings.session).is_safe_redirection(url)


async def test_login_ignores_backslash_redirect(client: AsyncClient) -> None:
    resp = await login(client, target_url="https://evil.com\\.example.com/")
    assert "evil.com" not in (resp["redirect"] or "")


# --- issuer from the Host header --------------------------------------------------------


async def test_unknown_host_gets_no_issuer(client: AsyncClient) -> None:
    resp = await client.get(
        "/.well-known/openid-configuration", headers={"Host": "evil.example"}
    )
    assert resp.status_code == 400
    assert "evil.example" not in resp.text
    resp = await client.post(
        "/api/oidc/token",
        data={"grant_type": "client_credentials"},
        auth=("machine", "machine-secret"),
        headers={"Host": "evil.example"},
    )
    assert resp.status_code == 400
    assert "access_token" not in resp.text


# --- CSRF cookie tossing ----------------------------------------------------------------


async def test_csrf_cookie_is_host_prefixed_over_https(client: AsyncClient) -> None:
    resp = await client.get("/")
    assert resp.status_code == 200
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith("__Host-authelia_csrf=")
    assert "secure" in cookie.lower()
    assert "domain=" not in cookie.lower()


async def test_tossed_csrf_cookie_is_ignored(client: AsyncClient) -> None:
    # A sibling subdomain can set `authelia_csrf` for the parent domain, never the
    # __Host- cookie: a matching pair built from the tossed one must not pass.
    client.cookies.set("authelia_csrf", "t" * 32, domain="example.com")
    resp = await client.post(
        "/login",
        data={"username": "john", "password": "password", "csrf_token": "t" * 32},
    )
    assert resp.status_code == 403
    assert (await client.get("/api/v1/state")).json()["username"] in ("", None)


# --- JSON API content type --------------------------------------------------------------


@pytest.mark.parametrize(
    "content_type",
    ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""],
)
async def test_state_changing_api_calls_must_be_json(
    client: AsyncClient, content_type: str
) -> None:
    await login(client)
    notifications_before = read_notifications()
    resp = await client.post(
        "/api/v1/user/session/elevation",
        content=b"",
        headers={"Content-Type": content_type},
    )
    assert resp.status_code == 415
    assert read_notifications() == notifications_before  # no code was emailed


async def test_json_api_call_is_accepted(client: AsyncClient) -> None:
    await login(client)
    resp = await client.post(
        "/api/v1/user/session/elevation",
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    assert resp.status_code == 200


async def test_forward_auth_is_not_json_restricted(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/authz/forward-auth",
        headers={
            "Content-Type": "text/plain",
            "X-Forwarded-Host": "public.example.com",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Uri": "/",
            "X-Forwarded-Method": "POST",
        },
    )
    assert resp.status_code == 200


# --- password reset start ---------------------------------------------------------------


async def test_reset_start_does_not_wait_for_email(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An SMTP round trip for real users only would reveal which usernames exist."""
    monkeypatch.setattr(reset_module, "BACKGROUND_DELIVERY", True)
    release = asyncio.Event()
    sent: list[str] = []

    async def slow_send(self, user, **kwargs) -> None:  # noqa: ANN001, ANN003
        await release.wait()
        sent.append(user.username)

    monkeypatch.setattr(NotificationService, "send_password_reset_link", slow_send)

    started = time.monotonic()
    resp = await client.post(
        "/api/v1/reset-password/identity/start", json={"username": "john"}
    )
    assert resp.status_code == 204
    assert time.monotonic() - started < 2
    assert sent == []

    release.set()
    await asyncio.gather(*reset_module._deliveries)  # noqa: SLF001
    assert sent == ["john"]


async def test_reset_start_failure_is_only_logged(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reset_module, "BACKGROUND_DELIVERY", True)

    async def broken_send(self, user, **kwargs) -> None:  # noqa: ANN001, ANN003
        raise RuntimeError("smtp down")

    monkeypatch.setattr(NotificationService, "send_password_reset_link", broken_send)
    for username in ("john", "nobody"):
        resp = await client.post(
            "/api/v1/reset-password/identity/start", json={"username": username}
        )
        assert resp.status_code == 204
    await asyncio.gather(*reset_module._deliveries)  # noqa: SLF001


# --- OIDC redirect_uris ------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "javascript:alert(document.domain)",
        "JavaScript://x/%0aalert(1)",
        "data:text/html,<script>alert(1)</script>",
        "https://app.example.com/cb#frag",
        "/relative/callback",
        "https:///no-host",
        "https://app.example.com\\@evil.com/",
    ],
)
def test_dangerous_redirect_uris_rejected(uri: str) -> None:
    with pytest.raises(ValidationError):
        OIDCClientConfig(client_id="c", client_secret="s", redirect_uris=[uri])


@pytest.mark.parametrize(
    "uri",
    ["https://app.example.com/cb", "http://127.0.0.1:8080/cb", "com.example.app:/cb"],
)
def test_redirect_uris_accepted(uri: str) -> None:
    OIDCClientConfig(client_id="c", client_secret="s", redirect_uris=[uri])


# --- access log redaction ---------------------------------------------------------------


def test_access_log_redacts_credentials_in_query() -> None:
    import logging

    from app.infrastructure.log import RedactQueryFilter, configure_logging

    configure_logging(settings.log)
    assert any(
        isinstance(f, RedactQueryFilter)
        for f in logging.getLogger("uvicorn.access").filters
    )
    # uvicorn.access: '%s - "%s %s HTTP/%s" %d'
    record = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        (
            "10.0.0.1:5000",
            "GET",
            "/reset-password/finish?token=s3cr3t-T0ken&rd=https://a.example.com/",
            "1.1",
            200,
        ),
        None,
    )
    RedactQueryFilter().filter(record)
    line = record.getMessage()
    assert "s3cr3t-T0ken" not in line
    assert "token=[REDACTED]&rd=https://a.example.com/" in line
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, "GET /cb?Code=abc&ID=x1", (), None
    )
    RedactQueryFilter().filter(record)
    assert record.getMessage() == "GET /cb?Code=[REDACTED]&ID=[REDACTED]"


async def test_one_time_code_digest_is_keyed(
    client: AsyncClient, db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An elevation code has ~40 bits of entropy: a plain SHA-256 in a leaked database
    is brute-forced offline, so the digest is an HMAC under a key the DB doesn't hold."""
    import hashlib
    import re

    from pydantic import SecretStr
    from sqlalchemy import select

    from app.domain.identity.repositories.models.identity import OneTimeCode

    await login(client)
    assert (await client.post("/api/v1/user/session/elevation")).status_code == 200
    code = re.search(r"^\s{4}(\w+)\s*$", read_notifications(), re.M).group(1)

    stored = (await db_session.execute(select(OneTimeCode.code_digest))).scalar_one()
    assert stored != hashlib.sha256(code.encode()).hexdigest()

    # Under another storage key the same code no longer matches.
    original = settings.storage_encryption_key
    monkeypatch.setattr(settings, "storage_encryption_key", SecretStr("x" * 32))
    wrong = await client.put("/api/v1/user/session/elevation", json={"code": code})
    assert wrong.status_code == 401
    monkeypatch.setattr(settings, "storage_encryption_key", original)
    ok = await client.put("/api/v1/user/session/elevation", json={"code": code})
    assert ok.status_code == 200

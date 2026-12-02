"""Forward-auth with OIDC access tokens (Authorization: Bearer …)."""

from __future__ import annotations

import base64
from datetime import timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.oidc.repositories.oidc_repository import OIDCRepository
from app.domain.oidc.schemas.oidc import TokenKind, TokenRecordSchema
from app.domain.oidc.services.bearer_authz_service import audience_matches
from app.domain.oidc.services.token_service import ACCESS_PREFIX
from app.infrastructure.clock import utcnow
from app.infrastructure.config import OIDCClientConfig, settings
from app.infrastructure.crypto import random_token, token_digest

FORWARD_AUTH = "/api/v1/authz/forward-auth"


def _forward(host: str, uri: str = "/") -> dict[str, str]:
    return {
        "X-Forwarded-Host": host,
        "X-Forwarded-Uri": uri,
        "X-Forwarded-Method": "GET",
        "X-Forwarded-Proto": "https",
    }


def _basic(client_id: str, secret: str) -> dict[str, str]:
    raw = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


async def _client_token(
    client: AsyncClient, client_id: str, secret: str, scope: str, audience: str
) -> str:
    resp = await client.post(
        "/api/oidc/token",
        data={"grant_type": "client_credentials", "scope": scope, "audience": audience},
        headers=_basic(client_id, secret),
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


async def _user_token(
    db_session: AsyncSession,
    *,
    amr: list[str],
    audience: list[str],
    scopes: list[str] | None = None,
    username: str = "john",
) -> str:
    token = ACCESS_PREFIX + random_token(32)
    now = utcnow()
    await OIDCRepository(db_session).create_token(
        TokenRecordSchema(
            signature=token_digest(token, settings.oidc_hmac_secret.get_secret_value()),
            kind=TokenKind.ACCESS,
            grant_id="grant-1",
            client_id="bearer-app",
            username=username,
            subject="subject-1",
            scopes=scopes or ["openid", "authelia.bearer.authz"],
            audience=audience,
            extra={"amr": amr},
            issued_at=now,
            expires_at=now + timedelta(hours=1),
        )
    )
    return token


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_client_credentials_token_authorizes_client_rule(
    client: AsyncClient,
) -> None:
    token = await _client_token(
        client,
        "bearer-machine",
        "bearer-machine-secret",
        "authelia.bearer.authz",
        "https://api.example.com/v1",
    )
    ok = await client.get(
        FORWARD_AUTH,
        headers={**_forward("api.example.com", "/v1/items"), **_bearer(token)},
    )
    assert ok.status_code == 200
    assert "remote-user" not in ok.headers  # a client, not a user

    outside = await client.get(
        FORWARD_AUTH,
        headers={**_forward("api.example.com", "/v2/items"), **_bearer(token)},
    )
    assert outside.status_code == 401
    assert outside.headers["www-authenticate"].startswith(
        'Bearer error="invalid_token"'
    )


async def test_token_without_bearer_scope_is_rejected(client: AsyncClient) -> None:
    token = await _client_token(
        client, "machine", "machine-secret", "read", "https://api.example.com"
    )
    resp = await client.get(
        FORWARD_AUTH, headers={**_forward("api.example.com", "/v1/x"), **_bearer(token)}
    )
    assert resp.status_code == 401
    assert "invalid_token" in resp.headers["www-authenticate"]


async def test_revoked_token_is_rejected(client: AsyncClient) -> None:
    token = await _client_token(
        client,
        "bearer-machine",
        "bearer-machine-secret",
        "authelia.bearer.authz",
        "https://api.example.com/v1",
    )
    revoked = await client.post(
        "/api/oidc/revocation",
        data={"token": token},
        headers=_basic("bearer-machine", "bearer-machine-secret"),
    )
    assert revoked.status_code == 200
    resp = await client.get(
        FORWARD_AUTH, headers={**_forward("api.example.com", "/v1/x"), **_bearer(token)}
    )
    assert resp.status_code == 401


async def test_user_token_level_follows_amr(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    audience = ["https://singlefactor.example.com", "https://secure.example.com"]
    one_factor = await _user_token(db_session, amr=["pwd"], audience=audience)
    ok = await client.get(
        FORWARD_AUTH,
        headers={**_forward("singlefactor.example.com"), **_bearer(one_factor)},
    )
    assert ok.status_code == 200
    assert ok.headers["remote-user"] == "john"
    assert ok.headers["remote-groups"] == "admins,dev"
    # two_factor target: valid token but not enough → challenge, not a redirect.
    weak = await client.get(
        FORWARD_AUTH, headers={**_forward("secure.example.com"), **_bearer(one_factor)}
    )
    assert weak.status_code == 401
    assert weak.headers["www-authenticate"].startswith("Basic")

    two_factor = await _user_token(
        db_session, amr=["mfa", "otp", "pwd"], audience=audience
    )
    strong = await client.get(
        FORWARD_AUTH, headers={**_forward("secure.example.com"), **_bearer(two_factor)}
    )
    assert strong.status_code == 200


async def test_user_token_for_deleted_user_is_rejected(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    token = await _user_token(
        db_session,
        amr=["pwd"],
        audience=["https://singlefactor.example.com"],
        username="ghost",
    )
    resp = await client.get(
        FORWARD_AUTH, headers={**_forward("singlefactor.example.com"), **_bearer(token)}
    )
    assert resp.status_code == 401


async def test_bearer_disabled_by_default_on_other_endpoints(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    # auth-request keeps the default strategies (Basic only) → the token is ignored.
    token = await _user_token(
        db_session, amr=["pwd"], audience=["https://singlefactor.example.com"]
    )
    resp = await client.get(
        "/api/v1/authz/auth-request",
        headers={
            "X-Original-URL": "https://singlefactor.example.com/",
            **_bearer(token),
        },
    )
    assert resp.status_code == 401
    assert resp.headers["location"].startswith("https://auth.example.com/?rd=")


@pytest.mark.parametrize(
    ("audience", "url", "expected"),
    [
        ("https://api.example.com/v1", "https://api.example.com/v1", True),
        ("https://api.example.com/v1", "https://api.example.com/v1/items?q=1", True),
        ("https://api.example.com/v1", "https://api.example.com/v10", False),
        ("https://api.example.com", "https://api.example.com/anything", True),
        ("https://api.example.com", "http://api.example.com/", False),
        ("https://api.example.com", "https://evil.example.com/", False),
    ],
)
def test_audience_matching(audience: str, url: str, expected: bool) -> None:
    assert audience_matches(audience, url) is expected


def test_bearer_client_requirements() -> None:
    base = {
        "client_id": "c",
        "client_secret": "s",
        "redirect_uris": ["https://c.example.com/cb"],
        "scopes": ["openid", "authelia.bearer.authz"],
    }
    with pytest.raises(ValueError, match="audience is required"):
        OIDCClientConfig.model_validate(base)
    with pytest.raises(ValueError, match="require_pkce"):
        OIDCClientConfig.model_validate({**base, "audience": ["https://x.example.com"]})
    with pytest.raises(ValueError, match="consent_mode must be explicit"):
        OIDCClientConfig.model_validate(
            {
                **base,
                "audience": ["https://x.example.com"],
                "require_pkce": True,
                "pkce_challenge_method": "S256",
                "consent_mode": "implicit",
            }
        )


async def test_code_flow_token_opens_protected_site(client: AsyncClient) -> None:
    """End to end: login → consent → code (PKCE) → token → forward-auth with Bearer."""
    from tests.conftest import login
    from tests.test_oidc import _consent, pkce_pair, query

    await login(client)
    verifier, challenge = pkce_pair()
    request = {
        "response_type": "code",
        "client_id": "bearer-app",
        "redirect_uri": "https://bearer.example.com/callback",
        "scope": "openid authelia.bearer.authz",
        "audience": "https://singlefactor.example.com",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "state-123",
    }
    # Bearer clients must push the request first (PAR).
    direct = await client.get("/api/oidc/authorization", params=request)
    assert query(direct)["error"] == "invalid_request"
    pushed = await client.post(
        "/api/oidc/pushed-authorization-request",
        data=request,
        headers=_basic("bearer-app", "bearer-app-secret"),
    )
    assert pushed.status_code == 201, pushed.text
    resp = await client.get(
        "/api/oidc/authorization",
        params={"client_id": "bearer-app", "request_uri": pushed.json()["request_uri"]},
    )
    submitted = await _consent(client, resp, "accept")
    back = await client.get(submitted.headers["location"])
    assert back.status_code == 302, back.text
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(back)["code"],
            "redirect_uri": "https://bearer.example.com/callback",
            "code_verifier": verifier,
        },
        headers=_basic("bearer-app", "bearer-app-secret"),
    )
    assert token.status_code == 200, token.text
    access = token.json()["access_token"]

    client.cookies.clear()  # only the token authenticates from here on
    ok = await client.get(
        FORWARD_AUTH,
        headers={**_forward("singlefactor.example.com"), **_bearer(access)},
    )
    assert ok.status_code == 200
    assert ok.headers["remote-user"] == "john"
    # Granted audience did not include secure.example.com.
    other = await client.get(
        FORWARD_AUTH, headers={**_forward("secure.example.com"), **_bearer(access)}
    )
    assert other.status_code == 401

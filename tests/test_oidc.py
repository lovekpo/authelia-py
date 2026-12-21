from __future__ import annotations

import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import fakeredis.aioredis
import pytest
from httpx import AsyncClient, Response
from joserfc import jwt
from joserfc.jwk import KeySet

from app.domain.session.repositories.session_repository import SessionRepository
from app.domain.session.schemas.session import AuthenticationLevel
from app.infrastructure.config import settings
from tests.conftest import PORTAL, login

AUTHZ = "/api/oidc/authorization"
CALLBACK = "https://app.example.com/callback"


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def basic(client_id: str, secret: str) -> dict[str, str]:
    raw = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


def query(resp: Response) -> dict[str, str]:
    location = resp.headers["location"]
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


async def authorize(client: AsyncClient, **params: str) -> Response:
    base = {
        "client_id": "app-implicit",
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "openid profile email groups offline_access",
        "state": "state-123",
        "nonce": "nonce-456",
    }
    base.update(params)
    return await client.get(AUTHZ, params={k: v for k, v in base.items() if v != ""})


async def code_flow(client: AsyncClient, **params: str) -> tuple[dict, str]:
    """Login + authorize + token exchange for app-implicit. Returns (tokens, verifier)."""
    verifier, challenge = pkce_pair()
    resp = await authorize(
        client, code_challenge=challenge, code_challenge_method="S256", **params
    )
    assert resp.status_code == 302, resp.text
    result = query(resp)
    assert resp.headers["location"].startswith(CALLBACK)
    assert result["state"] == "state-123"
    assert result["iss"] == PORTAL
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": result["code"],
            "redirect_uri": CALLBACK,
            "code_verifier": verifier,
        },
        headers=basic("app-implicit", "app-secret"),
    )
    assert token.status_code == 200, token.text
    assert token.headers["cache-control"] == "no-store"
    return token.json(), result["code"]


async def keyset(client: AsyncClient) -> KeySet:
    return KeySet.import_key_set((await client.get("/jwks.json")).json())


async def set_level(
    client: AsyncClient, redis: fakeredis.aioredis.FakeRedis, level: AuthenticationLevel
) -> None:
    repo = SessionRepository(redis, settings.session.key_prefix)
    session_id = client.cookies["authelia_session"]
    session = await repo.get(session_id)
    assert session is not None
    session.level = level
    await repo.save(session, 3600)


# ---- discovery ---------------------------------------------------------------------


async def test_discovery_and_jwks(client: AsyncClient) -> None:
    doc = (await client.get("/.well-known/openid-configuration")).json()
    assert doc["issuer"] == PORTAL
    assert doc["authorization_endpoint"] == PORTAL + AUTHZ
    assert doc["token_endpoint"] == PORTAL + "/api/oidc/token"
    assert doc["code_challenge_methods_supported"] == ["S256"]
    assert "client_credentials" in doc["grant_types_supported"]
    oauth = (await client.get("/.well-known/oauth-authorization-server")).json()
    assert oauth["issuer"] == PORTAL
    keys = (await client.get("/jwks.json")).json()["keys"]
    assert keys[0]["kid"] == "test-key"
    assert "d" not in keys[0]  # never publish the private part


async def test_cors_on_discovery(client: AsyncClient) -> None:
    resp = await client.get(
        "/.well-known/openid-configuration",
        headers={"Origin": "https://app.example.com"},
    )
    assert resp.headers["access-control-allow-origin"] == "https://app.example.com"
    other = await client.get(
        "/.well-known/openid-configuration", headers={"Origin": "https://evil.com"}
    )
    assert "access-control-allow-origin" not in other.headers


async def test_disabled_provider_404s(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.identity_providers, "oidc", None)
    assert (await client.get("/.well-known/openid-configuration")).status_code == 404
    assert (await client.get(AUTHZ)).status_code == 404


# ---- authorization -----------------------------------------------------------------


async def test_anonymous_is_sent_to_portal(client: AsyncClient) -> None:
    resp = await authorize(client)
    assert resp.status_code == 302
    location = resp.headers["location"]
    assert location.startswith(PORTAL + "/?rd=")
    rd = query(resp)["rd"]
    assert rd.startswith(PORTAL + AUTHZ + "?")
    assert "client_id=app-implicit" in rd


async def test_prompt_none_without_session(client: AsyncClient) -> None:
    resp = await authorize(client, prompt="none")
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(CALLBACK)
    assert query(resp)["error"] == "login_required"


async def test_redirect_uri_mismatch_renders_error(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(client, redirect_uri="https://evil.com/callback")
    assert resp.status_code == 400
    assert "location" not in resp.headers
    assert "invalid_request" in resp.text


async def test_unknown_client_renders_error(client: AsyncClient) -> None:
    resp = await authorize(client, client_id="nope")
    assert resp.status_code == 400
    assert "location" not in resp.headers


async def test_invalid_scope_redirects_error(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(client, scope="openid admin")
    assert resp.status_code == 302
    assert query(resp)["error"] == "invalid_scope"
    assert query(resp)["state"] == "state-123"


async def test_full_code_flow_with_pkce(client: AsyncClient) -> None:
    await login(client)
    tokens, _ = await code_flow(client)
    assert tokens["token_type"] == "Bearer"
    assert tokens["access_token"].startswith("authelia_at_")
    assert tokens["refresh_token"].startswith("authelia_rt_")
    assert set(tokens["scope"].split()) == {
        "openid",
        "profile",
        "email",
        "groups",
        "offline_access",
    }

    id_token = jwt.decode(
        tokens["id_token"], await keyset(client), algorithms=["RS256"]
    )
    claims = id_token.claims
    assert id_token.header["kid"] == "test-key"
    assert claims["iss"] == PORTAL
    assert "app-implicit" in claims["aud"]
    assert claims["azp"] == "app-implicit"
    assert claims["nonce"] == "nonce-456"
    assert claims["email"] == "john@example.com"
    assert claims["preferred_username"] == "john"
    assert claims["groups"] == ["admins", "dev"]
    assert claims["amr"] == ["pwd"]
    assert re.fullmatch(r"[0-9a-f-]{36}", claims["sub"])  # opaque, not the username
    digest = hashlib.sha256(tokens["access_token"].encode()).digest()[:16]
    assert claims["at_hash"] == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    info = await client.get(
        "/api/oidc/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert info.status_code == 200
    assert info.json()["sub"] == claims["sub"]
    assert info.json()["email"] == "john@example.com"


async def test_subject_is_stable(client: AsyncClient) -> None:
    await login(client)
    first, _ = await code_flow(client)
    second, _ = await code_flow(client)
    keys = await keyset(client)
    sub1 = jwt.decode(first["id_token"], keys).claims["sub"]
    sub2 = jwt.decode(second["id_token"], keys).claims["sub"]
    assert sub1 == sub2


async def test_wrong_pkce_verifier(client: AsyncClient) -> None:
    await login(client)
    _, challenge = pkce_pair()
    resp = await authorize(
        client, code_challenge=challenge, code_challenge_method="S256"
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(resp)["code"],
            "redirect_uri": CALLBACK,
            "code_verifier": "x" * 50,
        },
        headers=basic("app-implicit", "app-secret"),
    )
    assert token.status_code == 400
    assert token.json()["error"] == "invalid_grant"


async def test_plain_pkce_rejected_by_default(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client, code_challenge="a" * 43, code_challenge_method="plain"
    )
    assert query(resp)["error"] == "invalid_request"


async def test_code_reuse_revokes_grant(client: AsyncClient) -> None:
    await login(client)
    verifier, challenge = pkce_pair()
    resp = await authorize(
        client, code_challenge=challenge, code_challenge_method="S256"
    )
    form = {
        "grant_type": "authorization_code",
        "code": query(resp)["code"],
        "redirect_uri": CALLBACK,
        "code_verifier": verifier,
    }
    first = await client.post(
        "/api/oidc/token", data=form, headers=basic("app-implicit", "app-secret")
    )
    assert first.status_code == 200
    again = await client.post(
        "/api/oidc/token", data=form, headers=basic("app-implicit", "app-secret")
    )
    assert again.status_code == 400
    assert again.json()["error"] == "invalid_grant"
    info = await client.get(
        "/api/oidc/userinfo",
        headers={"Authorization": f"Bearer {first.json()['access_token']}"},
    )
    assert info.status_code == 401
    assert "invalid_token" in info.headers["www-authenticate"]


async def test_redirect_uri_must_match_on_exchange(client: AsyncClient) -> None:
    await login(client)
    verifier, challenge = pkce_pair()
    resp = await authorize(
        client, code_challenge=challenge, code_challenge_method="S256"
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(resp)["code"],
            "redirect_uri": "https://app.example.com/other",
            "code_verifier": verifier,
        },
        headers=basic("app-implicit", "app-secret"),
    )
    assert token.json()["error"] == "invalid_grant"


async def test_wrong_client_secret(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/oidc/token",
        data={"grant_type": "authorization_code", "code": "x"},
        headers=basic("app-implicit", "wrong"),
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"
    assert resp.headers["www-authenticate"].startswith("Basic")


async def test_refresh_rotation_and_reuse_detection(client: AsyncClient) -> None:
    await login(client)
    tokens, _ = await code_flow(client)
    old_refresh = tokens["refresh_token"]
    refreshed = await client.post(
        "/api/oidc/token",
        data={"grant_type": "refresh_token", "refresh_token": old_refresh},
        headers=basic("app-implicit", "app-secret"),
    )
    assert refreshed.status_code == 200, refreshed.text
    new = refreshed.json()
    assert new["refresh_token"] != old_refresh
    claims = jwt.decode(new["id_token"], await keyset(client)).claims
    assert "nonce" not in claims

    narrowed = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": new["refresh_token"],
            "scope": "openid profile",
        },
        headers=basic("app-implicit", "app-secret"),
    )
    assert narrowed.status_code == 200
    assert narrowed.json()["scope"] == "openid profile"
    latest = narrowed.json()["refresh_token"]

    reuse = await client.post(
        "/api/oidc/token",
        data={"grant_type": "refresh_token", "refresh_token": old_refresh},
        headers=basic("app-implicit", "app-secret"),
    )
    assert reuse.status_code == 400
    assert reuse.json()["error"] == "invalid_grant"
    # The whole grant is revoked, including the latest refresh token.
    after = await client.post(
        "/api/oidc/token",
        data={"grant_type": "refresh_token", "refresh_token": latest},
        headers=basic("app-implicit", "app-secret"),
    )
    assert after.json()["error"] == "invalid_grant"


async def test_refresh_cannot_widen_scope(client: AsyncClient) -> None:
    await login(client)
    tokens, _ = await code_flow(client, scope="openid offline_access")
    resp = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": tokens["refresh_token"],
            "scope": "openid email",
        },
        headers=basic("app-implicit", "app-secret"),
    )
    assert resp.json()["error"] == "invalid_scope"


async def test_no_refresh_without_offline_access(client: AsyncClient) -> None:
    await login(client)
    tokens, _ = await code_flow(client, scope="openid profile")
    assert "refresh_token" not in tokens


# ---- public clients ----------------------------------------------------------------


async def test_public_client_requires_pkce(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="public-app",
        redirect_uri="https://spa.example.com/callback",
        scope="openid profile",
    )
    assert resp.status_code == 302
    assert query(resp)["error"] == "invalid_request"


async def test_public_client_flow(client: AsyncClient) -> None:
    await login(client)
    verifier, challenge = pkce_pair()
    resp = await authorize(
        client,
        client_id="public-app",
        redirect_uri="https://spa.example.com/callback",
        scope="openid email",
        code_challenge=challenge,
        code_challenge_method="S256",
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "client_id": "public-app",
            "code": query(resp)["code"],
            "redirect_uri": "https://spa.example.com/callback",
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text
    assert "id_token" in token.json()


async def test_public_client_cannot_introspect(client: AsyncClient) -> None:
    """RFC 7662 §2.1: introspection requires client authentication. A public client
    (``none``) would otherwise learn the user and scope of any token issued to it.
    Revocation stays open to public clients (RFC 7009 §2.1)."""
    await login(client)
    verifier, challenge = pkce_pair()
    resp = await authorize(
        client,
        client_id="public-app",
        redirect_uri="https://spa.example.com/callback",
        scope="openid email",
        code_challenge=challenge,
        code_challenge_method="S256",
    )
    tokens = (
        await client.post(
            "/api/oidc/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "public-app",
                "code": query(resp)["code"],
                "redirect_uri": "https://spa.example.com/callback",
                "code_verifier": verifier,
            },
        )
    ).json()

    intro = await client.post(
        "/api/oidc/introspection",
        data={"token": tokens["access_token"], "client_id": "public-app"},
    )
    assert intro.status_code == 401
    assert intro.json()["error"] == "invalid_client"

    discovery = (await client.get("/.well-known/openid-configuration")).json()
    assert "none" not in discovery["introspection_endpoint_auth_methods_supported"]
    assert "none" in discovery["revocation_endpoint_auth_methods_supported"]

    revoked = await client.post(
        "/api/oidc/revocation",
        data={"token": tokens["access_token"], "client_id": "public-app"},
    )
    assert revoked.status_code == 200


# ---- consent -----------------------------------------------------------------------


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)


async def _consent(
    client: AsyncClient, resp: Response, decision: str, **extra: str
) -> Response:
    assert resp.status_code == 302
    location = resp.headers["location"]
    assert location.startswith(PORTAL + "/consent?id=")
    page = await client.get(location)
    assert page.status_code == 200
    return await client.post(
        "/consent",
        data={
            "csrf_token": _csrf(page.text),
            "id": query(resp)["id"],
            "decision": decision,
            **extra,
        },
    )


async def test_explicit_consent_accept(client: AsyncClient) -> None:
    await login(client)
    params = {
        "client_id": "app-explicit",
        "redirect_uri": "https://explicit.example.com/callback",
        "scope": "openid email",
    }
    resp = await authorize(client, **params)
    page = await client.get(resp.headers["location"])
    assert "Explicit App" in page.text
    submitted = await _consent(client, resp, "accept")
    assert submitted.status_code == 303
    assert "consent_id=" in submitted.headers["location"]
    back = await client.get(submitted.headers["location"])
    assert back.status_code == 302
    assert back.headers["location"].startswith(
        "https://explicit.example.com/callback?code="
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(back)["code"],
            "redirect_uri": "https://explicit.example.com/callback",
            "client_id": "app-explicit",
            "client_secret": "explicit-secret",
        },
    )
    assert token.status_code == 200, token.text
    # The consent id cannot be replayed.
    replay = await client.get(submitted.headers["location"])
    assert query(replay)["error"] == "access_denied"
    # Explicit mode asks again next time.
    again = await authorize(client, **params)
    assert again.headers["location"].startswith(PORTAL + "/consent")


async def test_explicit_consent_reject(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-explicit",
        redirect_uri="https://explicit.example.com/callback",
        scope="openid",
    )
    submitted = await _consent(client, resp, "reject")
    assert submitted.status_code == 303
    assert submitted.headers["location"].startswith(
        "https://explicit.example.com/callback"
    )
    assert query(submitted)["error"] == "access_denied"
    assert query(submitted)["state"] == "state-123"


async def test_consent_requires_csrf(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-explicit",
        redirect_uri="https://explicit.example.com/callback",
        scope="openid",
    )
    bad = await client.post(
        "/consent",
        data={"id": query(resp)["id"], "decision": "accept", "csrf_token": "x"},
    )
    assert bad.status_code == 403


async def test_consent_belongs_to_user(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-explicit",
        redirect_uri="https://explicit.example.com/callback",
        scope="openid",
    )
    await login(client, username="harry")
    page = await client.get(resp.headers["location"])
    assert page.status_code == 403


async def test_preconfigured_consent_is_remembered(client: AsyncClient) -> None:
    await login(client)
    params = {
        "client_id": "app-preconf",
        "redirect_uri": "https://preconf.example.com/callback",
        "scope": "openid profile",
    }
    resp = await authorize(client, **params)
    submitted = await _consent(client, resp, "accept", remember="on")
    back = await client.get(submitted.headers["location"])
    assert back.headers["location"].startswith(
        "https://preconf.example.com/callback?code="
    )
    again = await authorize(client, **params)
    assert again.status_code == 302
    assert again.headers["location"].startswith(
        "https://preconf.example.com/callback?code="
    )
    # prompt=consent forces the page anyway.
    forced = await authorize(client, prompt="consent", **params)
    assert forced.headers["location"].startswith(PORTAL + "/consent")


async def test_prompt_none_requires_consent(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-explicit",
        redirect_uri="https://explicit.example.com/callback",
        scope="openid",
        prompt="none",
    )
    assert query(resp)["error"] == "consent_required"


# ---- authentication level ----------------------------------------------------------


async def test_two_factor_client_requires_second_factor(
    client: AsyncClient, fake_redis: fakeredis.aioredis.FakeRedis
) -> None:
    await login(client)
    params = {
        "client_id": "app-2fa",
        "redirect_uri": "https://secure-app.example.com/callback",
        "scope": "openid",
    }
    resp = await authorize(client, **params)
    assert resp.headers["location"].startswith(PORTAL + "/?rd=")
    await set_level(client, fake_redis, AuthenticationLevel.TWO_FACTOR)
    resp = await authorize(client, **params)
    assert resp.headers["location"].startswith(
        "https://secure-app.example.com/callback?code="
    )


async def test_prompt_login_forces_reauthentication(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(client, prompt="login")
    assert resp.headers["location"].startswith(PORTAL + "/?rd=")
    rd = query(resp)["rd"]
    assert "auth_after=" in rd and "prompt=login" not in rd
    # The old session is gone.
    assert (await client.get("/api/v1/state")).json()["authentication_level"] == 0
    await login(client)
    back = await client.get(rd)
    assert back.headers["location"].startswith(CALLBACK + "?code=")


# ---- client credentials / introspection / revocation -------------------------------


async def test_client_credentials(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "client_credentials",
            "scope": "read",
            "audience": "https://api.example.com",
        },
        headers=basic("machine", "machine-secret"),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scope"] == "read"
    assert "refresh_token" not in body and "id_token" not in body

    intro = await client.post(
        "/api/oidc/introspection",
        data={"token": body["access_token"]},
        headers=basic("machine", "machine-secret"),
    )
    assert intro.json()["active"] is True
    assert intro.json()["client_id"] == "machine"
    assert intro.json()["aud"] == ["https://api.example.com"]
    assert "username" not in intro.json()

    userinfo = await client.get(
        "/api/oidc/userinfo",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert userinfo.status_code == 401


async def test_client_credentials_scope_rules(client: AsyncClient) -> None:
    for scope in ("openid", "admin"):
        resp = await client.post(
            "/api/oidc/token",
            data={"grant_type": "client_credentials", "scope": scope},
            headers=basic("machine", "machine-secret"),
        )
        assert resp.json()["error"] == "invalid_scope"
    resp = await client.post(
        "/api/oidc/token",
        data={"grant_type": "client_credentials"},
        headers=basic("app-implicit", "app-secret"),
    )
    assert resp.json()["error"] == "unauthorized_client"


async def test_introspection_and_revocation(client: AsyncClient) -> None:
    await login(client)
    tokens, _ = await code_flow(client)
    auth = basic("app-implicit", "app-secret")
    intro = await client.post(
        "/api/oidc/introspection", data={"token": tokens["access_token"]}, headers=auth
    )
    body = intro.json()
    assert body["active"] is True
    assert body["username"] == "john"
    assert body["token_type"] == "Bearer"

    other = await client.post(
        "/api/oidc/introspection",
        data={"token": tokens["access_token"]},
        headers=basic("machine", "machine-secret"),
    )
    assert other.json() == {"active": False}

    unauth = await client.post(
        "/api/oidc/introspection", data={"token": tokens["access_token"]}
    )
    assert unauth.status_code == 401

    revoked = await client.post(
        "/api/oidc/revocation", data={"token": tokens["refresh_token"]}, headers=auth
    )
    assert revoked.status_code == 200
    # Revoking the refresh token revokes the whole grant.
    for token in (tokens["access_token"], tokens["refresh_token"]):
        intro = await client.post(
            "/api/oidc/introspection", data={"token": token}, headers=auth
        )
        assert intro.json() == {"active": False}

    unknown = await client.post(
        "/api/oidc/revocation", data={"token": "does-not-exist"}, headers=auth
    )
    assert unknown.status_code == 200

"""OIDC compatibility: response modes, private_key_jwt, PAR, custom claims, auth_after."""

from __future__ import annotations

import re
import time
import uuid
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import AsyncClient, Response
from joserfc import jwt
from joserfc.jwk import ECKey, KeySet, RSAKey
from pydantic import ValidationError

from app.domain.user.repositories.file_user_repository import FileUserRepository
from app.infrastructure.config import (
    FileBackendConfig,
    OIDCClientConfig,
    OIDCConfig,
    settings,
)
from tests.conftest import PORTAL, login
from tests.test_oidc import CALLBACK, _consent, authorize, basic, pkce_pair, query

FIXTURES = Path(__file__).parent / "fixtures"
TOKEN_URL = PORTAL + "/api/oidc/token"
PAR = "/api/oidc/pushed-authorization-request"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def _form_fields(resp: Response) -> tuple[str, dict[str, str]]:
    """(action, hidden inputs) of a form_post response page."""
    assert resp.status_code == 200, resp.text
    action = re.search(
        r'<form id="oidc-form-post" method="post" action="([^"]+)"', resp.text
    )
    assert action is not None, resp.text
    fields = re.findall(
        r'<input type="hidden" name="([^"]+)" value="([^"]*)">', resp.text
    )
    return unescape(action.group(1)), {k: unescape(v) for k, v in fields}


def _fragment(resp: Response) -> dict[str, str]:
    fragment = urlsplit(resp.headers["location"]).fragment
    return {k: v[0] for k, v in parse_qs(fragment).items()}


# ---- user extra attributes ----------------------------------------------------------


async def test_file_backend_extra_attributes() -> None:
    assert settings.authentication_backend.file is not None
    repo = FileUserRepository(settings.authentication_backend.file)
    john = await repo.get_details("john")
    assert john is not None
    assert john.extra == {
        "department": "R&D",
        "employee_number": 1001,
        "contractor": False,
        "projects": ["apollo", "gemini"],
    }  # `not_configured` is not exposed
    assert john.attribute("employee_number") == 1001
    assert john.attribute("email") == "john@example.com"
    harry = await repo.get_details("harry")
    assert harry is not None and harry.extra == {}  # bad integer dropped, not fatal


def test_extra_attribute_names_are_validated() -> None:
    with pytest.raises(ValidationError, match="standard attribute"):
        FileBackendConfig(extra_attributes={"groups": {}})
    with pytest.raises(ValidationError, match="invalid attribute name"):
        FileBackendConfig(extra_attributes={"bad-name": {}})


# ---- response modes -----------------------------------------------------------------


async def test_form_post_response(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(client, response_mode="form_post")
    action, fields = _form_fields(resp)
    assert action == CALLBACK
    assert fields["state"] == "state-123" and fields["iss"] == PORTAL
    assert fields["code"].startswith("authelia_ac_")
    assert resp.headers["cache-control"] == "no-store"


async def test_form_post_error(client: AsyncClient) -> None:
    resp = await authorize(client, response_mode="form_post", prompt="none")
    _, fields = _form_fields(resp)
    assert fields["error"] == "login_required"


async def test_form_post_consent_denied(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-explicit",
        redirect_uri="https://explicit.example.com/callback",
        scope="openid profile",
        response_mode="form_post",
    )
    denied = await _consent(client, resp, "reject")
    action, fields = _form_fields(denied)
    assert action == "https://explicit.example.com/callback"
    assert (fields["error"], fields["state"]) == ("access_denied", "state-123")


async def test_fragment_response(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-claims",
        redirect_uri="https://claims.example.com/callback",
        scope="openid",
        response_mode="fragment",
    )
    assert resp.status_code == 302
    assert urlsplit(resp.headers["location"]).query == ""
    assert _fragment(resp)["code"].startswith("authelia_ac_")


async def test_response_mode_must_be_allowed(client: AsyncClient) -> None:
    await login(client)
    # app-implicit allows form_post and query (the default), not fragment.
    resp = await authorize(client, response_mode="fragment")
    assert query(resp)["error"] == "invalid_request"
    unknown = await authorize(client, response_mode="web_message")
    assert query(unknown)["error"] == "invalid_request"


# ---- custom claims ------------------------------------------------------------------


async def _claims_tokens(client: AsyncClient, scope: str) -> dict[str, Any]:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-claims",
        redirect_uri="https://claims.example.com/callback",
        scope=scope,
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(resp)["code"],
            "redirect_uri": "https://claims.example.com/callback",
        },
        headers=basic("app-claims", "claims-secret"),
    )
    assert token.status_code == 200, token.text
    return token.json()


async def test_custom_scope_claims(client: AsyncClient) -> None:
    tokens = await _claims_tokens(client, "openid profile hr")
    keys = KeySet.import_key_set((await client.get("/jwks.json")).json())
    id_claims = jwt.decode(tokens["id_token"], keys).claims
    # claims_policy.id_token puts `department` in the ID token; the rest stays in userinfo.
    assert id_claims["department"] == "R&D"
    assert "employee_id" not in id_claims and "projects" not in id_claims
    assert id_claims["preferred_username"] == "john"

    info = await client.get(
        "/api/oidc/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert info.json() | {"sub": None} == {
        "sub": None,
        "name": "John Doe",
        "preferred_username": "john",
        "department": "R&D",
        "employee_id": 1001,  # custom_claims maps it to employee_number
        "projects": ["apollo", "gemini"],
    }


async def test_custom_claims_need_the_scope(client: AsyncClient) -> None:
    tokens = await _claims_tokens(client, "openid profile")
    info = await client.get(
        "/api/oidc/userinfo",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert "department" not in info.json()


async def test_discovery_lists_compat_features(client: AsyncClient) -> None:
    doc = (await client.get("/.well-known/openid-configuration")).json()
    assert doc["pushed_authorization_request_endpoint"] == PORTAL + PAR
    assert doc["require_pushed_authorization_requests"] is False
    assert set(doc["response_modes_supported"]) == {"form_post", "query", "fragment"}
    assert "private_key_jwt" in doc["token_endpoint_auth_methods_supported"]
    assert "hr" in doc["scopes_supported"]
    assert {"department", "employee_id", "projects"} <= set(doc["claims_supported"])


def test_custom_scope_and_policy_validation() -> None:
    with pytest.raises(ValidationError, match="built-in scope"):
        OIDCConfig(scopes={"profile": {"claims": ["x"]}})
    with pytest.raises(ValidationError, match="reserved"):
        OIDCConfig(scopes={"hr": {"claims": ["sub"]}})
    with pytest.raises(ValidationError, match="unknown claims_policy"):
        OIDCConfig(
            clients=[
                {
                    "client_id": "x",
                    "client_secret": "s",
                    "redirect_uris": ["https://x/cb"],
                    "claims_policy": "missing",
                }
            ]
        )


# ---- private_key_jwt ----------------------------------------------------------------


def _assertion(
    key_file: str = "client_rsa.pem",
    alg: str = "RS256",
    kid: str = "jwt-rsa",
    **overrides: Any,
) -> str:
    pem = (FIXTURES / key_file).read_text()
    key = (ECKey if alg.startswith("ES") else RSAKey).import_key(pem)
    now = int(time.time())
    claims = {
        "iss": "app-jwt",
        "sub": "app-jwt",
        "aud": TOKEN_URL,
        "iat": now,
        "exp": now + 60,
        "jti": str(uuid.uuid4()),
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode({"alg": alg, "kid": kid}, claims, key, algorithms=[alg])


async def _cc(client: AsyncClient, assertion: str, **extra: str) -> Response:
    return await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion,
            **extra,
        },
    )


async def test_private_key_jwt(client: AsyncClient) -> None:
    assertion = _assertion()
    ok = await _cc(client, assertion)
    assert ok.status_code == 200, ok.text
    replay = await _cc(client, assertion)
    assert (replay.status_code, replay.json()["error"]) == (401, "invalid_client")
    ec = await _cc(client, _assertion("client_ec.pem", "ES256", "jwt-ec"))
    assert ec.status_code == 200, ec.text
    issuer_aud = await _cc(client, _assertion(aud=PORTAL))
    assert issuer_aud.status_code == 200, issuer_aud.text


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "https://elsewhere.example.com/token"},
        {"exp": int(time.time()) - 120},
        {"exp": int(time.time()) + 7200},  # too long-lived
        {"jti": None},
        {"sub": "someone-else"},
        {"iss": "app-implicit", "sub": "app-implicit"},  # a secret-based client
    ],
)
async def test_private_key_jwt_rejections(
    client: AsyncClient, overrides: dict[str, Any]
) -> None:
    resp = await _cc(client, _assertion(**overrides))
    assert (resp.status_code, resp.json()["error"]) == (401, "invalid_client")


async def test_private_key_jwt_wrong_key_or_method(client: AsyncClient) -> None:
    other = RSAKey.generate_key(2048, private=True)
    forged = jwt.encode(
        {"alg": "RS256", "kid": "jwt-rsa"},
        {
            "iss": "app-jwt",
            "sub": "app-jwt",
            "aud": TOKEN_URL,
            "exp": int(time.time()) + 60,
            "jti": "x",
        },
        other,
        algorithms=["RS256"],
    )
    assert (await _cc(client, forged)).status_code == 401
    # A registered private_key_jwt client cannot fall back to a secret.
    basic_auth = await client.post(
        "/api/oidc/token",
        data={"grant_type": "client_credentials"},
        headers=basic("app-jwt", "anything"),
    )
    assert basic_auth.status_code == 401
    # Two methods at once is a malformed request.
    both = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "client_credentials",
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": _assertion(),
        },
        headers=basic("app-jwt", "anything"),
    )
    assert (both.status_code, both.json()["error"]) == (400, "invalid_request")


async def test_private_key_jwt_code_flow(client: AsyncClient) -> None:
    await login(client)
    resp = await authorize(
        client,
        client_id="app-jwt",
        redirect_uri="https://jwt.example.com/callback",
        scope="openid profile",
    )
    token = await client.post(
        "/api/oidc/token",
        data={
            "grant_type": "authorization_code",
            "code": query(resp)["code"],
            "redirect_uri": "https://jwt.example.com/callback",
            "client_id": "app-jwt",
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": _assertion(),
        },
    )
    assert token.status_code == 200, token.text
    assert "id_token" in token.json()


def test_private_key_jwt_client_validation() -> None:
    pem = (FIXTURES / "client_rsa.pub.pem").read_text()
    base = {
        "client_id": "x",
        "redirect_uris": ["https://x/cb"],
        "token_endpoint_auth_method": "private_key_jwt",
    }
    with pytest.raises(ValidationError, match="requires public_keys"):
        OIDCClientConfig(**base)
    with pytest.raises(ValidationError, match="must not have a secret"):
        OIDCClientConfig(**base, client_secret="s", public_keys=[{"key": pem}])
    with pytest.raises(ValidationError, match="no public key uses"):
        OIDCClientConfig(
            **base, public_keys=[{"key": pem}], token_endpoint_auth_signing_alg="ES256"
        )
    with pytest.raises(ValidationError, match="only used with private_key_jwt"):
        OIDCClientConfig(
            client_id="y",
            client_secret="s",
            redirect_uris=["https://y/cb"],
            public_keys=[{"key": pem}],
        )


# ---- pushed authorization requests (RFC 9126) ---------------------------------------


def _par_params(**overrides: str) -> dict[str, str]:
    params = {
        "client_id": "app-implicit",
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "openid profile",
        "state": "state-par",
    }
    params.update(overrides)
    return params


async def _push(client: AsyncClient, **overrides: str) -> Response:
    return await client.post(
        PAR, data=_par_params(**overrides), headers=basic("app-implicit", "app-secret")
    )


async def test_par_flow(client: AsyncClient) -> None:
    pushed = await _push(client)
    assert pushed.status_code == 201, pushed.text
    body = pushed.json()
    assert body["request_uri"].startswith("urn:ietf:params:oauth:request_uri:")
    assert body["expires_in"] == 300
    assert pushed.headers["cache-control"] == "no-store"
    request_uri = body["request_uri"]

    # Anonymous: the login detour carries only client_id + request_uri.
    anonymous = await client.get(
        "/api/oidc/authorization",
        params={"client_id": "app-implicit", "request_uri": request_uri},
    )
    assert anonymous.status_code == 302
    assert "scope" not in anonymous.headers["location"]

    await login(client)
    # Query parameters other than client_id / request_uri are ignored.
    resp = await client.get(
        "/api/oidc/authorization",
        params={
            "client_id": "app-implicit",
            "request_uri": request_uri,
            "state": "tampered",
        },
    )
    result = query(resp)
    assert result["state"] == "state-par" and result["code"]

    # Single use: once the code is issued the request_uri is spent.
    again = await client.get(
        "/api/oidc/authorization",
        params={"client_id": "app-implicit", "request_uri": request_uri},
    )
    assert again.status_code == 400
    assert "invalid_request_uri" in again.text


async def test_par_request_uri_is_bound_to_the_client(client: AsyncClient) -> None:
    request_uri = (await _push(client)).json()["request_uri"]
    await login(client)
    resp = await client.get(
        "/api/oidc/authorization",
        params={"client_id": "app-explicit", "request_uri": request_uri},
    )
    assert resp.status_code == 400
    unknown = await client.get(
        "/api/oidc/authorization",
        params={"client_id": "app-implicit", "request_uri": "urn:nope"},
    )
    assert unknown.status_code == 400


async def test_par_requires_client_authentication(client: AsyncClient) -> None:
    resp = await client.post(
        PAR, data=_par_params(), headers=basic("app-implicit", "wrong")
    )
    assert (resp.status_code, resp.json()["error"]) == (401, "invalid_client")
    mismatch = await client.post(
        PAR,
        data=_par_params(client_id="app-explicit"),
        headers=basic("app-implicit", "app-secret"),
    )
    assert mismatch.status_code == 401


async def test_par_validates_the_request(client: AsyncClient) -> None:
    bad_scope = await _push(client, scope="openid admin")
    assert (bad_scope.status_code, bad_scope.json()["error"]) == (400, "invalid_scope")
    nested = await _push(client, request_uri="urn:ietf:params:oauth:request_uri:x")
    assert nested.json()["error"] == "invalid_request"


async def test_par_public_client(client: AsyncClient) -> None:
    _, challenge = pkce_pair()
    resp = await client.post(
        PAR,
        data={
            "client_id": "public-app",
            "redirect_uri": "https://spa.example.com/callback",
            "response_type": "code",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert resp.status_code == 201, resp.text


async def test_par_enforced_globally(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert settings.oidc is not None
    monkeypatch.setattr(settings.oidc.pushed_authorizations, "enforce", True)
    await login(client)
    resp = await authorize(client)
    assert query(resp)["error"] == "invalid_request"
    doc = (await client.get("/.well-known/openid-configuration")).json()
    assert doc["require_pushed_authorization_requests"] is True


# ---- auth_after (re-authentication marker) ------------------------------------------


async def test_forged_auth_after_does_not_skip_prompt_login(
    client: AsyncClient,
) -> None:
    await login(client)
    resp = await authorize(client, prompt="login", auth_after="0")
    # Still sent to log in again (portal) instead of getting a code.
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(PORTAL)
    assert "code" not in query(resp)

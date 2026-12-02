from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import AsyncClient

from app.domain.authorization.schemas.authorization import (
    AccessTargetSchema,
    SubjectSchema,
)
from app.domain.authorization.services.authorizer import Authorizer
from app.infrastructure.config import (
    AccessControlConfig,
    Policy,
    ServerEndpointsConfig,
    settings,
)
from tests.conftest import login

FORWARD_AUTH = "/api/v1/authz/forward-auth"


def _forward(
    host: str, uri: str = "/", method: str = "GET", proto: str = "https"
) -> dict:
    return {
        "X-Forwarded-Host": host,
        "X-Forwarded-Uri": uri,
        "X-Forwarded-Method": method,
        "X-Forwarded-Proto": proto,
    }


# --- rule engine (pure) ------------------------------------------------------------------


def _target(domain: str, path: str = "/", method: str = "GET", ip: str | None = None):
    return AccessTargetSchema(
        scheme="https", domain=domain, path=path, method=method, remote_ip=ip
    )


@pytest.fixture
def authorizer() -> Authorizer:
    return Authorizer(settings.access_control)


ANON = SubjectSchema()
JOHN = SubjectSchema(username="john", groups=["admins", "dev"])
HARRY = SubjectSchema(username="harry", groups=["dev"])


def test_rule_order_and_default(authorizer: Authorizer) -> None:
    assert authorizer.policy_for(_target("public.example.com"), ANON) is Policy.BYPASS
    assert (
        authorizer.policy_for(_target("secure.example.com"), JOHN) is Policy.TWO_FACTOR
    )
    assert authorizer.policy_for(_target("unknown.example.com"), JOHN) is Policy.DENY


def test_subject_rules(authorizer: Authorizer) -> None:
    assert (
        authorizer.policy_for(_target("admin.example.com"), JOHN) is Policy.TWO_FACTOR
    )
    assert authorizer.policy_for(_target("admin.example.com"), HARRY) is Policy.DENY
    # Anonymous: the subject cannot be decided yet → must sign in first.
    assert (
        authorizer.policy_for(_target("admin.example.com"), ANON) is Policy.ONE_FACTOR
    )


def test_networks_and_wildcards(authorizer: Authorizer) -> None:
    inside = _target("x.internal.example.com", ip="10.1.2.3")
    outside = _target("x.internal.example.com", ip="8.8.8.8")
    assert authorizer.policy_for(inside, ANON) is Policy.BYPASS
    assert authorizer.policy_for(outside, ANON) is Policy.DENY


def test_user_placeholder(authorizer: Authorizer) -> None:
    assert (
        authorizer.policy_for(_target("john.home.example.com"), JOHN)
        is Policy.ONE_FACTOR
    )
    assert authorizer.policy_for(_target("john.home.example.com"), HARRY) is Policy.DENY
    assert (
        authorizer.policy_for(_target("john.home.example.com"), ANON)
        is Policy.ONE_FACTOR
    )


def test_resources_and_methods(authorizer: Authorizer) -> None:
    assert (
        authorizer.policy_for(_target("dev.example.com", "/api/x"), JOHN)
        is Policy.ONE_FACTOR
    )
    assert (
        authorizer.policy_for(_target("dev.example.com", "/api/x", "POST"), JOHN)
        is Policy.DENY
    )
    assert (
        authorizer.policy_for(_target("dev.example.com", "/web"), JOHN) is Policy.DENY
    )


def test_domain_regex_named_groups() -> None:
    config = AccessControlConfig.model_validate(
        {
            "default_policy": "deny",
            "rules": [
                {
                    "domain_regex": r"^(?P<User>\w+)\.users\.example\.com$",
                    "policy": "one_factor",
                }
            ],
        }
    )
    authorizer = Authorizer(config)
    assert (
        authorizer.policy_for(_target("john.users.example.com"), JOHN)
        is Policy.ONE_FACTOR
    )
    assert (
        authorizer.policy_for(_target("john.users.example.com"), HARRY) is Policy.DENY
    )


# --- forward-auth endpoint -------------------------------------------------------------


async def test_bypass_allows_anonymous(client: AsyncClient) -> None:
    resp = await client.get(FORWARD_AUTH, headers=_forward("public.example.com"))
    assert resp.status_code == 200
    assert "remote-user" not in resp.headers


async def test_anonymous_redirected_to_portal(client: AsyncClient) -> None:
    resp = await client.get(
        FORWARD_AUTH, headers=_forward("secure.example.com", "/a?b=1")
    )
    assert resp.status_code == 302
    location = urlsplit(resp.headers["location"])
    assert location.netloc == "auth.example.com"
    query = parse_qs(location.query)
    assert query["rd"] == ["https://secure.example.com/a?b=1"]
    assert query["rm"] == ["GET"]


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("secure.example.com:8443", "https://secure.example.com:8443/a"),
        ("Secure.Example.com:443", "https://secure.example.com/a"),
    ],
)
async def test_redirect_keeps_non_default_port(
    client: AsyncClient, host: str, expected: str
) -> None:
    resp = await client.get(FORWARD_AUTH, headers=_forward(host, "/a"))
    assert resp.status_code == 302  # the rule still matches on the hostname
    assert parse_qs(urlsplit(resp.headers["location"]).query)["rd"] == [expected]

    resp = await client.get(
        "/api/v1/authz/auth-request", headers={"X-Original-URL": f"https://{host}/a"}
    )
    assert resp.status_code == 401
    assert parse_qs(urlsplit(resp.headers["location"]).query)["rd"] == [expected]


async def test_invalid_forwarded_port_is_rejected(client: AsyncClient) -> None:
    resp = await client.get(
        FORWARD_AUTH, headers=_forward("secure.example.com:99999", "/a")
    )
    assert resp.status_code == 400


async def test_non_get_uses_303(client: AsyncClient) -> None:
    headers = _forward("secure.example.com", method="POST")
    resp = await client.post(FORWARD_AUTH, headers=headers)
    assert resp.status_code == 303


async def test_xhr_gets_401(client: AsyncClient) -> None:
    headers = {**_forward("secure.example.com"), "X-Requested-With": "XMLHttpRequest"}
    resp = await client.get(FORWARD_AUTH, headers=headers)
    assert resp.status_code == 401


async def test_one_factor_session(client: AsyncClient) -> None:
    await login(client)
    ok = await client.get(FORWARD_AUTH, headers=_forward("singlefactor.example.com"))
    assert ok.status_code == 200
    assert ok.headers["remote-user"] == "john"
    assert ok.headers["remote-groups"] == "admins,dev"
    assert ok.headers["remote-email"] == "john@example.com"
    assert ok.headers["remote-name"] == "John Doe"
    # two_factor target still needs the second factor
    need_2fa = await client.get(FORWARD_AUTH, headers=_forward("secure.example.com"))
    assert need_2fa.status_code == 302


async def test_authenticated_but_denied_is_403(client: AsyncClient) -> None:
    await login(client, username="harry")
    resp = await client.get(FORWARD_AUTH, headers=_forward("admin.example.com"))
    assert resp.status_code == 403


async def test_auth_request_returns_401_with_location(client: AsyncClient) -> None:
    resp = await client.get(
        "/api/v1/authz/auth-request",
        headers={
            "X-Original-URL": "https://secure.example.com/x",
            "X-Original-Method": "GET",
        },
    )
    assert resp.status_code == 401
    assert resp.headers["location"].startswith("https://auth.example.com/?rd=")


async def test_ext_authz_uses_forwarded_path(client: AsyncClient) -> None:
    resp = await client.get(
        "/api/v1/authz/ext-authz/deep/path",
        headers={
            "X-Forwarded-Host": "public.example.com",
            "X-Forwarded-Proto": "https",
        },
    )
    assert resp.status_code == 200


async def test_basic_auth(client: AsyncClient) -> None:
    good = base64.b64encode(b"john:password").decode()
    bad = base64.b64encode(b"john:nope").decode()
    ok = await client.get(
        FORWARD_AUTH,
        headers={
            **_forward("singlefactor.example.com"),
            "Authorization": f"Basic {good}",
        },
    )
    assert ok.status_code == 200
    assert ok.headers["remote-user"] == "john"
    denied = await client.get(
        FORWARD_AUTH,
        headers={
            **_forward("singlefactor.example.com"),
            "Authorization": f"Basic {bad}",
        },
    )
    assert denied.status_code == 401
    assert denied.headers["www-authenticate"].startswith("Basic")
    # Basic auth is one factor only; a two_factor target gets the challenge back
    # (not a portal redirect, which would loop for a non-browser client).
    insufficient = await client.get(
        FORWARD_AUTH,
        headers={**_forward("secure.example.com"), "Authorization": f"Basic {good}"},
    )
    assert insufficient.status_code == 401
    assert insufficient.headers["www-authenticate"].startswith("Basic")


async def test_unknown_scheme_falls_through_to_session(client: AsyncClient) -> None:
    # An upstream app's own token is not ours to judge → normal portal redirect.
    resp = await client.get(
        FORWARD_AUTH,
        headers={**_forward("secure.example.com"), "Authorization": "Bearer xyz"},
    )
    assert resp.status_code == 302


async def test_proxy_authorization_strategy(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    endpoints = ServerEndpointsConfig.model_validate(
        {
            "authz": {
                "forward-auth": {
                    "authn_strategies": [
                        {"name": "HeaderProxyAuthorization", "schemes": ["basic"]},
                        {"name": "CookieSession"},
                    ]
                }
            }
        }
    )
    monkeypatch.setattr(settings.server, "endpoints", endpoints)
    bad = base64.b64encode(b"john:nope").decode()
    resp = await client.get(
        FORWARD_AUTH,
        headers={
            **_forward("singlefactor.example.com"),
            "Proxy-Authorization": f"Basic {bad}",
        },
    )
    assert resp.status_code == 407
    assert resp.headers["proxy-authenticate"].startswith("Basic")
    # The Authorization header is no longer consulted.
    good = base64.b64encode(b"john:password").decode()
    ignored = await client.get(
        FORWARD_AUTH,
        headers={
            **_forward("singlefactor.example.com"),
            "Authorization": f"Basic {good}",
        },
    )
    assert ignored.status_code == 302


def test_auth_request_only_strategy_is_rejected_elsewhere() -> None:
    with pytest.raises(ValueError, match="only valid for auth-request"):
        ServerEndpointsConfig.model_validate(
            {
                "authz": {
                    "forward-auth": {
                        "authn_strategies": [
                            {"name": "HeaderAuthRequestProxyAuthorization"}
                        ]
                    }
                }
            }
        )


async def test_unprotected_domain_is_401(client: AsyncClient) -> None:
    resp = await client.get(FORWARD_AUTH, headers=_forward("app.other.org"))
    assert resp.status_code == 401


async def test_missing_headers_is_400(client: AsyncClient) -> None:
    resp = await client.get(FORWARD_AUTH)
    assert resp.status_code == 400


async def test_inactivity_logs_out(client: AsyncClient, monkeypatch) -> None:  # noqa: ANN001
    from datetime import timedelta

    from app.domain.session.services import session_service as module

    await login(client)
    real_now = module.utcnow
    monkeypatch.setattr(module, "utcnow", lambda: real_now() + timedelta(minutes=10))
    resp = await client.get(FORWARD_AUTH, headers=_forward("singlefactor.example.com"))
    assert resp.status_code == 302


async def test_untrusted_forwarded_for_is_ignored(client: AsyncClient) -> None:
    # Peer 127.0.0.1 is trusted; the client is the right-most untrusted hop.
    resp = await client.get(
        FORWARD_AUTH,
        headers={
            **_forward("x.internal.example.com"),
            "X-Forwarded-For": "10.0.0.5, 8.8.8.8",
        },
    )
    # 8.8.8.8 is the real client (10.0.0.5 was spoofed to the left) → not internal.
    assert resp.status_code == 302

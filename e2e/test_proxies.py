"""End-to-end checks through real reverse proxies (Traefik forward-auth, NGINX
auth_request): redirects, cookie scope, identity headers, header spoofing, 2FA, OIDC."""

from __future__ import annotations

import re
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
from joserfc import jwt
from joserfc.jwk import KeySet

from e2e.conftest import (
    NGINX,
    PORTAL,
    browser,
    last_code,
    logged_ips,
    login,
    service_logs,
    url,
    whoami_header,
)

# --- forward-auth (Traefik) -------------------------------------------------------------


def test_bypass_rule_serves_anonymous(client: httpx.Client) -> None:
    resp = client.get(url("public"))
    assert resp.status_code == 200
    assert "Host: public.example.test" in resp.text


def test_anonymous_redirected_to_portal_with_target(client: httpx.Client) -> None:
    target = url("app", "/some/path?x=1")
    resp = client.get(target)
    assert resp.status_code == 302
    location = urlsplit(resp.headers["location"])
    assert f"{location.scheme}://{location.netloc}" == PORTAL
    assert parse_qs(location.query)["rd"] == [target]


def test_xhr_gets_401_instead_of_redirect(client: httpx.Client) -> None:
    resp = client.get(url("app"), headers={"X-Requested-With": "XMLHttpRequest"})
    assert resp.status_code == 401


def test_session_cookie_scoped_to_parent_domain(client: httpx.Client) -> None:
    resp = login(client)
    cookie = resp.headers["set-cookie"].lower()
    assert "domain=example.test" in cookie
    assert "secure" in cookie and "httponly" in cookie

    resp = client.get(url("app"))
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["john"]
    assert whoami_header(resp.text, "Remote-Groups") == ["admins,dev"]


def test_identity_headers_cannot_be_forged(client: httpx.Client) -> None:
    # Anonymous on a bypassed host: the proxy must drop client-sent Remote-* headers.
    resp = client.get(url("public"), headers={"Remote-User": "admin"})
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == []

    login(client, "harry")
    resp = client.get(
        url("app"), headers={"Remote-User": "john", "Remote-Groups": "admins"}
    )
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["harry"]
    assert whoami_header(resp.text, "Remote-Groups") == ["dev"]


def test_spoofed_forwarded_for_does_not_reach_network_rule(
    client: httpx.Client,
) -> None:
    # internal.example.test is bypassed for 10.0.0.0/8 only. Traefik strips
    # X-Forwarded-For from untrusted clients, so the claimed address never counts.
    resp = client.get(url("internal"), headers={"X-Forwarded-For": "10.1.2.3"})
    assert resp.status_code != 200
    resp = client.get(url("internal"), headers={"X-Real-IP": "10.1.2.3"})
    assert resp.status_code != 200


PROXY_IPS = {"172.30.0.10", "172.30.0.11"}


def test_client_ip_resolved_behind_both_proxies(client: httpx.Client) -> None:
    """The app records the real client address: not the proxy's, not a spoofed one."""
    spoof = {"X-Forwarded-For": "10.9.9.9", "X-Real-IP": "10.9.9.9"}
    via_traefik = f"probe-{uuid.uuid4().hex[:12]}"
    resp = client.post(
        f"{PORTAL}/api/v1/firstfactor",
        json={"username": via_traefik, "password": "x"},
        headers=spoof,
    )
    assert resp.status_code == 401
    via_nginx = f"probe-{uuid.uuid4().hex[:12]}"
    resp = client.get(url("app", port=NGINX), auth=(via_nginx, "x"), headers=spoof)
    assert resp.status_code == 302  # NGINX turns every 401 into the portal redirect

    for username in (via_traefik, via_nginx):
        ips = logged_ips(username)
        assert len(ips) == 1, ips
        assert not ips & (PROXY_IPS | {"10.9.9.9"}), ips


def test_basic_auth_header(client: httpx.Client) -> None:
    resp = client.get(url("app"), auth=("john", "password"))
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["john"]
    resp = client.get(url("app"), auth=("john", "wrong"))
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].lower().startswith("basic")


def test_group_rule(client: httpx.Client) -> None:
    login(client, "harry")
    assert client.get(url("admin")).status_code == 403
    with browser() as other:
        login(other)
        assert other.get(url("admin")).status_code == 200


def test_login_redirects_only_to_protected_domains(client: httpx.Client) -> None:
    target = url("app", "/after-login")
    assert login(client, target_url=target).json()["redirect"] == target
    evil = login(client, target_url="https://evil.example.com/").json()["redirect"]
    assert not (evil or "").startswith("https://evil.example.com")


def test_portal_csrf_cookie_behind_proxy(client: httpx.Client) -> None:
    """Behind the TLS-terminating proxy the CSRF cookie is still Secure + __Host-."""
    resp = client.get(f"{PORTAL}/")
    assert resp.status_code == 200
    cookie = resp.headers["set-cookie"]
    assert cookie.startswith("__Host-authelia_csrf=")
    assert "secure" in cookie.lower()


def test_language_choice_behind_proxy(client: httpx.Client) -> None:
    """The footer language choice is a Secure host-only cookie and sticks."""
    page = client.get(f"{PORTAL}/reset-password/start")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token
    resp = client.post(
        f"{PORTAL}/language",
        data={"csrf_token": token.group(1), "lang": "ko", "rd": "/settings"},
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/settings"
    cookie = resp.headers["set-cookie"].lower()
    assert cookie.startswith("authelia_lang=ko;")
    assert "secure" in cookie and "domain=" not in cookie
    home = client.get(f"{PORTAL}/", headers={"Accept-Language": "en"})
    assert '<html lang="ko"' in home.text


def test_non_json_api_call_refused_behind_proxy(client: httpx.Client) -> None:
    login(client)
    resp = client.post(
        f"{PORTAL}/api/v1/user/session/elevation",
        content=b"x",
        headers={"Content-Type": "text/plain"},
    )
    assert resp.status_code == 415


def test_unknown_host_has_no_oidc_issuer(client: httpx.Client) -> None:
    # Traefik routes only auth.example.test to the portal; ask authelia directly with
    # a foreign Host through the trusted proxy's forwarded host instead.
    resp = client.get(
        f"{PORTAL}/.well-known/openid-configuration",
        headers={"X-Forwarded-Host": "evil.example"},
    )
    assert resp.status_code == 200  # Traefik strips the client's X-Forwarded-Host
    assert resp.json()["issuer"] == PORTAL


def test_access_log_hides_emailed_tokens(client: httpx.Client) -> None:
    secret = f"tok{uuid.uuid4().hex}"
    resp = client.get(f"{PORTAL}/reset-password/revoke?token={secret}")
    assert resp.status_code == 200  # a confirmation page: nothing is revoked yet
    logs = service_logs("authelia")
    assert "/reset-password/revoke?token=[REDACTED]" in logs
    assert secret not in logs


def test_logout_ends_access(client: httpx.Client) -> None:
    login(client)
    assert client.get(url("app")).status_code == 200
    assert client.post(f"{PORTAL}/api/v1/logout", json={}).status_code == 200
    assert client.get(url("app")).status_code == 302


def test_session_shared_by_workers(client: httpx.Client) -> None:
    login(client)
    statuses = {client.get(url("app", f"/{i}")).status_code for i in range(20)}
    assert statuses == {200}


def test_two_factor_through_proxy(client: httpx.Client) -> None:
    login(client)
    resp = client.get(url("secure"))
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(PORTAL)

    # Elevate with the emailed one-time code, then (re)enrol a TOTP device.
    assert client.post(f"{PORTAL}/api/v1/user/session/elevation").status_code == 200
    resp = client.put(
        f"{PORTAL}/api/v1/user/session/elevation", json={"code": last_code()}
    )
    assert resp.status_code == 200, resp.text
    client.delete(f"{PORTAL}/api/v1/secondfactor/totp")
    resp = client.put(f"{PORTAL}/api/v1/secondfactor/totp/register")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    otp = pyotp.TOTP(body["secret"], digits=body["digits"], interval=body["period"])
    resp = client.post(
        f"{PORTAL}/api/v1/secondfactor/totp/register", json={"token": otp.now()}
    )
    assert resp.status_code == 204, resp.text

    target = url("secure", "/dashboard")
    resp = client.post(
        f"{PORTAL}/api/v1/secondfactor/totp",
        json={"token": otp.at(time.time() + 30), "target_url": target},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["redirect"] == target
    resp = client.get(target)
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["john"]


# --- auth_request (NGINX) ---------------------------------------------------------------


def test_nginx_anonymous_redirected_to_portal(client: httpx.Client) -> None:
    target = url("app", "/n?y=2", port=NGINX)
    resp = client.get(target)
    assert resp.status_code == 302
    location = urlsplit(resp.headers["location"])
    assert f"{location.scheme}://{location.netloc}" == PORTAL
    assert parse_qs(location.query)["rd"] == [target]


def test_nginx_shares_session_with_traefik_portal(client: httpx.Client) -> None:
    login(client)
    resp = client.get(url("app", port=NGINX), headers={"Remote-User": "admin"})
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["john"]


def test_nginx_basic_auth(client: httpx.Client) -> None:
    resp = client.get(url("app", port=NGINX), auth=("harry", "password"))
    assert resp.status_code == 200
    assert whoami_header(resp.text, "Remote-User") == ["harry"]


# --- OIDC behind the proxy --------------------------------------------------------------


def test_oidc_issuer_and_code_flow(client: httpx.Client) -> None:
    discovery = client.get(f"{PORTAL}/.well-known/openid-configuration").json()
    assert discovery["issuer"] == PORTAL
    assert discovery["authorization_endpoint"].startswith(PORTAL + "/")
    assert discovery["token_endpoint"].startswith(PORTAL + "/")

    login(client)
    redirect_uri = url("public", "/callback")
    resp = client.get(
        discovery["authorization_endpoint"],
        params={
            "client_id": "e2e-app",
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "scope": "openid profile email groups",
            "state": "st-123",
            "nonce": "n-456",
            "response_mode": "form_post",
        },
    )
    assert resp.status_code == 200, resp.text
    assert f'action="{redirect_uri}"' in resp.text
    code = resp.text.split('name="code" value="', 1)[1].split('"', 1)[0]

    resp = client.post(
        discovery["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
        },
        auth=("e2e-app", "e2e-secret"),
    )
    assert resp.status_code == 200, resp.text
    tokens = resp.json()

    # Every worker must sign with the configured key published in the JWKS.
    keys = KeySet.import_key_set(client.get(discovery["jwks_uri"]).json())
    claims = jwt.decode(tokens["id_token"], keys).claims
    assert claims["iss"] == PORTAL
    assert claims["aud"] in ("e2e-app", ["e2e-app"])
    assert claims["nonce"] == "n-456"

    userinfo = client.get(
        discovery["userinfo_endpoint"],
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    ).json()
    assert userinfo["preferred_username"] == "john"
    assert userinfo["groups"] == ["admins", "dev"]

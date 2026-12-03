"""Reverse-proxy integration tests (run through ``e2e/run.sh``).

The stack publishes Traefik on 127.0.0.1:8443 and NGINX on 127.0.0.1:9443. Every
``*.example.test`` name resolves to 127.0.0.1 inside this test process, so requests
carry the real Host/SNI and cookies are scoped exactly as a browser would scope them.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

E2E_DIR = Path(__file__).parent
CA_FILE = E2E_DIR / ".certs" / "example.test.crt"

PORTAL = "https://auth.example.test:8443"
TRAEFIK = 8443
NGINX = 9443
PASSWORD = "password"  # noqa: S105 - test users (e2e/config/users_database.yml)


def url(host: str, path: str = "/", port: int = TRAEFIK) -> str:
    return f"https://{host}.example.test:{port}{path}"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if os.environ.get("E2E"):
        return
    skip = pytest.mark.skip(reason="needs the e2e stack: run e2e/run.sh")
    for item in items:
        item.add_marker(skip)


@pytest.fixture(scope="session", autouse=True)
def _resolve_example_test() -> Iterator[None]:
    real = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        if isinstance(host, str) and (
            host == "example.test" or host.endswith(".example.test")
        ):
            host = "127.0.0.1"
        return real(host, *args, **kwargs)

    socket.getaddrinfo = getaddrinfo
    yield
    socket.getaddrinfo = real


def _json_api_content_type(request: httpx.Request) -> None:
    """Like the portal's fetch(): state-changing /api/v1 calls are always JSON."""
    if (
        request.url.path.startswith("/api/v1/")
        and request.method not in ("GET", "HEAD", "OPTIONS")
        and "content-type" not in request.headers
    ):
        request.headers["Content-Type"] = "application/json"


def browser() -> httpx.Client:
    """A fresh browser: own cookie jar, no automatic redirects."""
    return httpx.Client(
        verify=str(CA_FILE),
        timeout=15,
        trust_env=False,
        event_hooks={"request": [_json_api_content_type]},
    )


@pytest.fixture
def client() -> Iterator[httpx.Client]:
    with browser() as http:
        yield http


def login(
    http: httpx.Client, username: str = "john", target_url: str | None = None
) -> httpx.Response:
    resp = http.post(
        f"{PORTAL}/api/v1/firstfactor",
        json={"username": username, "password": PASSWORD, "target_url": target_url},
    )
    assert resp.status_code == 200, resp.text
    return resp


def compose_exec(service: str, *command: str) -> str:
    return subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(E2E_DIR / "docker-compose.yml"),
            "exec",
            "-T",
            service,
            *command,
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def service_logs(service: str) -> str:
    return subprocess.run(
        ["docker", "compose", "-f", str(E2E_DIR / "docker-compose.yml"), "logs"]
        + ["--no-color", service],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def read_notifications() -> str:
    return compose_exec("authelia", "cat", "/tmp/notification.txt")


def logged_ips(username: str) -> set[str]:
    """``remote_ip`` of the authentication attempts recorded for ``username``."""
    out = compose_exec(
        "mysql",
        "mysql",
        "-N",
        "-uauthelia",
        "-pauthelia",
        "authelia",
        "-e",
        f"SELECT remote_ip FROM authentication_logs WHERE username = '{username}'",
    )
    return {line.strip() for line in out.splitlines() if line.strip()}


def last_code() -> str:
    codes = re.findall(r"\n    ([A-Z0-9]{6,20})\n", read_notifications())
    assert codes, "no one-time code was sent"
    return codes[-1]


def whoami_header(body: str, name: str) -> list[str]:
    """Values of a request header as echoed back by traefik/whoami."""
    prefix = f"{name.lower()}:"
    return [
        line.split(":", 1)[1].strip()
        for line in body.splitlines()
        if line.lower().startswith(prefix)
    ]

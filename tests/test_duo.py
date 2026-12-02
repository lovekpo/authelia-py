from __future__ import annotations

from collections.abc import Iterator

import pytest
from httpx import AsyncClient

from app.domain.duo.schemas.duo import DuoDeviceSchema, DuoPreAuthSchema
from app.entrypoints.api.dependencies import get_duo_api_client
from app.infrastructure.config import settings
from app.main import app
from tests.conftest import login

PHONE = DuoDeviceSchema(device="DP1", display_name="iPhone", capabilities=["push"])
DESK = DuoDeviceSchema(device="DP2", display_name="Desk", capabilities=["phone"])


class FakeDuo:
    def __init__(self) -> None:
        self.preauth_result = DuoPreAuthSchema(result="auth", devices=[PHONE])
        self.auth_result = "allow"
        self.auth_calls: list[tuple[str, str, str]] = []

    async def preauth(self, username: str, ipaddr: str | None) -> DuoPreAuthSchema:
        return self.preauth_result

    async def auth(
        self,
        username: str,
        device: str,
        method: str,
        ipaddr: str | None,
        pushinfo: str | None = None,
    ) -> str:
        self.auth_calls.append((username, device, method))
        return self.auth_result


@pytest.fixture
def duo(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDuo]:
    monkeypatch.setattr(settings.duo_api, "hostname", "api-test.duosecurity.com")
    monkeypatch.setattr(settings.duo_api, "integration_key", "DIXXXXXXXXXXXXXXXXXX")
    fake = FakeDuo()
    app.dependency_overrides[get_duo_api_client] = lambda: fake
    yield fake
    app.dependency_overrides.pop(get_duo_api_client, None)


async def test_disabled_without_configuration(client: AsyncClient) -> None:
    await login(client)
    assert (await client.post("/api/v1/secondfactor/duo", json={})).status_code == 404


async def test_push_allow_single_device(client: AsyncClient, duo: FakeDuo) -> None:
    await login(client)
    resp = await client.post(
        "/api/v1/secondfactor/duo", json={"target_url": "https://secure.example.com/"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"] == "allow"
    assert resp.json()["redirect"] == "https://secure.example.com/"
    assert duo.auth_calls == [("john", "DP1", "push")]
    assert (await client.get("/api/v1/state")).json()["authentication_level"] == 2
    assert (await client.get("/api/v1/user/info")).json()["has_duo"] is True


async def test_push_denied(client: AsyncClient, duo: FakeDuo) -> None:
    await login(client)
    duo.auth_result = "deny"
    resp = await client.post("/api/v1/secondfactor/duo", json={})
    assert resp.status_code == 401
    assert (await client.get("/api/v1/state")).json()["authentication_level"] == 1


async def test_select_then_auth(client: AsyncClient, duo: FakeDuo) -> None:
    await login(client)
    duo.preauth_result = DuoPreAuthSchema(result="auth", devices=[PHONE, DESK])
    resp = await client.post("/api/v1/secondfactor/duo", json={})
    assert resp.json()["result"] == "select"
    assert {d["device"] for d in resp.json()["devices"]} == {"DP1", "DP2"}

    devices = (await client.get("/api/v1/secondfactor/duo_devices")).json()
    assert devices["result"] == "auth"

    bad = await client.post(
        "/api/v1/secondfactor/duo_device", json={"device": "DP2", "method": "push"}
    )
    assert bad.status_code == 400
    ok = await client.post(
        "/api/v1/secondfactor/duo_device", json={"device": "DP2", "method": "phone"}
    )
    assert ok.status_code == 204
    resp = await client.post("/api/v1/secondfactor/duo", json={})
    assert resp.json()["result"] == "allow"
    assert duo.auth_calls[-1] == ("john", "DP2", "phone")


async def test_enroll(client: AsyncClient, duo: FakeDuo, monkeypatch) -> None:
    await login(client)
    duo.preauth_result = DuoPreAuthSchema(
        result="enroll", enroll_url="https://duo.example/enroll"
    )
    resp = await client.post("/api/v1/secondfactor/duo", json={})
    assert resp.json() == {
        "result": "enroll",
        "redirect": None,
        "enroll_url": None,
        "devices": [],
    }
    monkeypatch.setattr(settings.duo_api, "enable_self_enrollment", True)
    resp = await client.post("/api/v1/secondfactor/duo", json={})
    assert resp.json()["enroll_url"] == "https://duo.example/enroll"


async def test_preauth_deny(client: AsyncClient, duo: FakeDuo) -> None:
    await login(client)
    duo.preauth_result = DuoPreAuthSchema(result="deny")
    assert (await client.post("/api/v1/secondfactor/duo", json={})).status_code == 401


async def test_requires_first_factor(client: AsyncClient, duo: FakeDuo) -> None:
    assert (await client.post("/api/v1/secondfactor/duo", json={})).status_code == 401

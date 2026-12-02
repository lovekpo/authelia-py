from __future__ import annotations

import hashlib
import json
import os
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from httpx import AsyncClient
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, encode_cbor

from app.infrastructure.config import settings
from tests.conftest import PORTAL, login
from tests.test_totp import elevate

RP_ID = "example.com"


class SoftAuthenticator:
    """Minimal P-256 "none"-attestation authenticator for end-to-end ceremonies."""

    def __init__(self, user_verification: bool = True) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.sign_count = 0
        self.uv = user_verification
        self.user_handle: str | None = None

    def _flags(self, attested: bool) -> int:
        return 0x01 | (0x04 if self.uv else 0) | (0x40 if attested else 0)

    def _cose_key(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return encode_cbor(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    @staticmethod
    def _client_data(kind: str, challenge: str, origin: str = PORTAL) -> bytes:
        return json.dumps(
            {
                "type": kind,
                "challenge": challenge,
                "origin": origin,
                "crossOrigin": False,
            }
        ).encode()

    def create(self, options: dict, origin: str = PORTAL) -> dict:
        self.user_handle = options["user"]["id"]
        auth_data = (
            hashlib.sha256(options["rp"]["id"].encode()).digest()
            + bytes([self._flags(attested=True)])
            + struct.pack(">I", self.sign_count)
            + bytes(16)
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self._cose_key()
        )
        attestation = encode_cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
        cid = bytes_to_base64url(self.credential_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(
                    self._client_data("webauthn.create", options["challenge"], origin)
                ),
                "attestationObject": bytes_to_base64url(attestation),
                "transports": ["internal"],
            },
            "clientExtensionResults": {"credProps": {"rk": True}},
        }

    def get(self, options: dict, origin: str = PORTAL) -> dict:
        self.sign_count += 1
        auth_data = (
            hashlib.sha256(options["rpId"].encode()).digest()
            + bytes([self._flags(attested=False)])
            + struct.pack(">I", self.sign_count)
        )
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        cid = bytes_to_base64url(self.credential_id)
        return {
            "id": cid,
            "rawId": cid,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(auth_data),
                "signature": bytes_to_base64url(signature),
                "userHandle": self.user_handle,
            },
            "clientExtensionResults": {},
        }


async def register(
    client: AsyncClient, authenticator: SoftAuthenticator, desc="Key"
) -> None:
    resp = await client.put(
        "/api/v1/secondfactor/webauthn/credential/register", json={"description": desc}
    )
    assert resp.status_code == 200, resp.text
    options = resp.json()
    assert options["rp"]["id"] == RP_ID
    resp = await client.post(
        "/api/v1/secondfactor/webauthn/credential/register",
        json={"credential": authenticator.create(options)},
    )
    assert resp.status_code == 201, resp.text


async def test_registration_requires_elevation(client: AsyncClient) -> None:
    await login(client)
    resp = await client.put(
        "/api/v1/secondfactor/webauthn/credential/register", json={"description": "k"}
    )
    assert resp.status_code == 403


async def test_assertion_without_credentials(client: AsyncClient) -> None:
    await login(client)
    assert (await client.get("/api/v1/secondfactor/webauthn")).status_code == 404


async def test_register_and_sign(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    authenticator = SoftAuthenticator()
    await register(client, authenticator)

    creds = (await client.get("/api/v1/secondfactor/webauthn/credentials")).json()
    assert len(creds) == 1
    assert creds[0]["description"] == "Key"
    assert creds[0]["transports"] == ["internal"]

    options = (await client.get("/api/v1/secondfactor/webauthn")).json()
    assert options["allowCredentials"][0]["id"] == bytes_to_base64url(
        authenticator.credential_id
    )
    resp = await client.post(
        "/api/v1/secondfactor/webauthn",
        json={
            "credential": authenticator.get(options),
            "target_url": "https://secure.example.com/",
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["redirect"] == "https://secure.example.com/"
    assert (await client.get("/api/v1/state")).json()["authentication_level"] == 2
    creds = (await client.get("/api/v1/secondfactor/webauthn/credentials")).json()
    assert creds[0]["last_used_at"] is not None


async def test_challenge_is_single_use(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    authenticator = SoftAuthenticator()
    await register(client, authenticator)
    options = (await client.get("/api/v1/secondfactor/webauthn")).json()
    assertion = authenticator.get(options)
    ok = await client.post(
        "/api/v1/secondfactor/webauthn", json={"credential": assertion}
    )
    assert ok.status_code == 200
    again = await client.post(
        "/api/v1/secondfactor/webauthn", json={"credential": assertion}
    )
    assert again.status_code == 401


async def test_wrong_origin_rejected(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    authenticator = SoftAuthenticator()
    await register(client, authenticator)
    options = (await client.get("/api/v1/secondfactor/webauthn")).json()
    resp = await client.post(
        "/api/v1/secondfactor/webauthn",
        json={"credential": authenticator.get(options, origin="https://evil.com")},
    )
    assert resp.status_code == 401


async def test_other_users_credential_rejected(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    johns = SoftAuthenticator()
    await register(client, johns)
    await login(client, username="harry")
    await elevate(client)
    await register(client, SoftAuthenticator())
    options = (await client.get("/api/v1/secondfactor/webauthn")).json()
    resp = await client.post(
        "/api/v1/secondfactor/webauthn", json={"credential": johns.get(options)}
    )
    assert resp.status_code == 401


async def test_rename_and_delete(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    await register(client, SoftAuthenticator(), desc="Old")
    cred_id = (await client.get("/api/v1/secondfactor/webauthn/credentials")).json()[0][
        "id"
    ]
    resp = await client.put(
        f"/api/v1/secondfactor/webauthn/credential/{cred_id}",
        json={"description": "New"},
    )
    assert resp.status_code == 204
    creds = (await client.get("/api/v1/secondfactor/webauthn/credentials")).json()
    assert creds[0]["description"] == "New"

    # Another user cannot touch it.
    await login(client, username="harry")
    resp = await client.put(
        f"/api/v1/secondfactor/webauthn/credential/{cred_id}", json={"description": "x"}
    )
    assert resp.status_code == 404
    await elevate(client)
    resp = await client.delete(f"/api/v1/secondfactor/webauthn/credential/{cred_id}")
    assert resp.status_code == 404

    await login(client)
    await elevate(client)
    resp = await client.delete(f"/api/v1/secondfactor/webauthn/credential/{cred_id}")
    assert resp.status_code == 204
    assert (await client.get("/api/v1/secondfactor/webauthn/credentials")).json() == []


async def test_duplicate_description_rejected(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    await register(client, SoftAuthenticator(), desc="Same")
    resp = await client.put(
        "/api/v1/secondfactor/webauthn/credential/register",
        json={"description": "Same"},
    )
    assert resp.status_code == 400


async def test_passkey_disabled_by_default(client: AsyncClient) -> None:
    assert (await client.get("/api/v1/firstfactor/passkey")).status_code == 404


@pytest.fixture
def passkeys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings.webauthn, "enable_passkey_login", True)


@pytest.mark.usefixtures("passkeys")
async def test_passkey_login(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    authenticator = SoftAuthenticator(user_verification=True)
    await register(client, authenticator)
    await client.post("/api/v1/logout", json={})
    client.cookies.clear()

    resp = await client.get("/api/v1/firstfactor/passkey")
    assert resp.status_code == 200
    assert "authelia_session" in client.cookies  # challenge carried by anon session
    options = resp.json()
    assert options.get("allowCredentials", []) == []
    resp = await client.post(
        "/api/v1/firstfactor/passkey",
        json={
            "credential": authenticator.get(options),
            "target_url": "https://secure.example.com/",
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["redirect"] == "https://secure.example.com/"
    state = (await client.get("/api/v1/state")).json()
    assert state["username"] == "john"
    assert state["authentication_level"] == 2


@pytest.mark.usefixtures("passkeys")
async def test_passkey_without_uv_is_one_factor(client: AsyncClient) -> None:
    await login(client)
    await elevate(client)
    authenticator = SoftAuthenticator(user_verification=True)
    await register(client, authenticator)
    client.cookies.clear()
    authenticator.uv = False
    options = (await client.get("/api/v1/firstfactor/passkey")).json()
    resp = await client.post(
        "/api/v1/firstfactor/passkey", json={"credential": authenticator.get(options)}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["redirect"] is None
    assert (await client.get("/api/v1/state")).json()["authentication_level"] == 1


@pytest.mark.usefixtures("passkeys")
async def test_passkey_unknown_credential(client: AsyncClient) -> None:
    options = (await client.get("/api/v1/firstfactor/passkey")).json()
    stranger = SoftAuthenticator()
    stranger.user_handle = bytes_to_base64url(os.urandom(16))
    resp = await client.post(
        "/api/v1/firstfactor/passkey", json={"credential": stranger.get(options)}
    )
    assert resp.status_code == 401


def test_base64_roundtrip() -> None:
    assert base64url_to_bytes(bytes_to_base64url(b"\x00\xff")) == b"\x00\xff"

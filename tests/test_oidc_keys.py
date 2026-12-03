"""OIDC issuer key rotation: publish first, then sign, then retire."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import AsyncClient
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from pydantic import ValidationError
from typer.testing import CliRunner

from app.domain.oidc.services.keys import KeyManager
from app.entrypoints.cli.main import app as cli
from app.infrastructure.config import (
    OIDCConfig,
    OIDCJWKConfig,
    config_file_path,
    settings,
)
from tests.conftest import login
from tests.test_oidc import code_flow, keyset


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


@pytest.fixture(scope="module")
def pems() -> dict[str, str]:
    return {"old": _pem(), "new": _pem()}


def _jwk(pems: dict[str, str], name: str, *, signing: bool = True) -> OIDCJWKConfig:
    return OIDCJWKConfig(key_id=name, key=pems[name], signing=signing)


def _use_keys(monkeypatch: pytest.MonkeyPatch, keys: list[OIDCJWKConfig]) -> None:
    assert settings.oidc is not None
    config = settings.oidc.model_copy(update={"issuer_private_keys": keys})
    monkeypatch.setattr(settings.identity_providers, "oidc", config)


async def _id_token(client: AsyncClient) -> str:
    tokens, _ = await code_flow(client)
    return tokens["id_token"]


async def test_rotation(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch, pems: dict[str, str]
) -> None:
    await login(client)

    # 1. The new key is published ahead of use; the old one still signs.
    _use_keys(monkeypatch, [_jwk(pems, "old"), _jwk(pems, "new", signing=False)])
    assert [k["kid"] for k in (await client.get("/jwks.json")).json()["keys"]] == [
        "old",
        "new",
    ]
    old_token = await _id_token(client)
    assert jwt.decode(old_token, await keyset(client)).header["kid"] == "old"

    # 2. The new key signs; tokens signed before still verify against the JWKS.
    _use_keys(monkeypatch, [_jwk(pems, "old", signing=False), _jwk(pems, "new")])
    new_token = await _id_token(client)
    keys = await keyset(client)
    assert jwt.decode(new_token, keys).header["kid"] == "new"
    assert jwt.decode(old_token, keys).header["kid"] == "old"
    discovery = (await client.get("/.well-known/openid-configuration")).json()
    assert discovery["id_token_signing_alg_values_supported"] == ["RS256"]

    # 3. The old key is retired: its tokens no longer verify.
    _use_keys(monkeypatch, [_jwk(pems, "new")])
    keys = await keyset(client)
    assert [k.kid for k in keys] == ["new"]
    jwt.decode(new_token, keys)
    with pytest.raises(JoseError):
        jwt.decode(old_token, keys)


def test_signing_key_is_the_first_signing_rs256_key(pems: dict[str, str]) -> None:
    config = OIDCConfig(jwks=[_jwk(pems, "old", signing=False), _jwk(pems, "new")])
    manager = KeyManager.from_config(config, allow_ephemeral=False)
    assert manager.signing_key()[1].kid == "new"
    assert [k.kid for k in manager.keys] == ["old", "new"]
    assert [k.signing for k in manager.keys] == [False, True]


def test_kid_defaults_to_the_thumbprint(pems: dict[str, str]) -> None:
    config = OIDCConfig(jwks=[OIDCJWKConfig(key=pems["old"])])
    manager = KeyManager.from_config(config, allow_ephemeral=False)
    assert manager.signing_key()[1].kid == manager.keys[0].key.thumbprint()


def test_a_signing_rs256_key_is_required(pems: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="RS256 key with signing: true"):
        OIDCConfig(jwks=[_jwk(pems, "old", signing=False)])


def test_key_ids_must_be_unique(pems: dict[str, str]) -> None:
    with pytest.raises(ValidationError, match="key_id values must be unique"):
        OIDCConfig(
            jwks=[
                OIDCJWKConfig(key_id="same", key=pems["old"]),
                OIDCJWKConfig(key_id="same", key=pems["new"], signing=False),
            ]
        )


def test_same_key_twice_is_rejected(pems: dict[str, str]) -> None:
    config = OIDCConfig(
        jwks=[
            OIDCJWKConfig(key_id="a", key=pems["old"]),
            OIDCJWKConfig(key_id="b", key=pems["old"], signing=False),
        ]
    )
    with pytest.raises(ValueError, match="configured twice"):
        KeyManager.from_config(config, allow_ephemeral=False)


def test_validate_config_lists_key_roles(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pems: dict[str, str]
) -> None:
    source = yaml.safe_load(Path(config_file_path()).read_text())
    source["identity_providers"]["oidc"]["jwks"] = [
        {"key_id": "old", "key": pems["old"], "signing": False},
        {"key_id": "new", "key": pems["new"]},
    ]
    path = tmp_path / "config.yml"
    path.write_text(yaml.safe_dump(source))
    monkeypatch.setenv("CONFIG_FILE", str(path))
    result = CliRunner().invoke(cli, ["validate-config"])
    assert result.exit_code == 0, result.output
    assert "OIDC key old (RS256): published only" in result.output
    assert "OIDC key new (RS256): signs ID tokens" in result.output


def test_public_key_set_contains_every_key(pems: dict[str, str]) -> None:
    config = OIDCConfig(jwks=[_jwk(pems, "old"), _jwk(pems, "new", signing=False)])
    manager = KeyManager.from_config(config, allow_ephemeral=False)
    assert isinstance(manager.public_key_set(), KeySet)
    assert {k["kid"] for k in manager.jwks()["keys"]} == {"old", "new"}
    assert all("d" not in k for k in manager.jwks()["keys"])

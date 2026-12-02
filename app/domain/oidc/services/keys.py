"""Issuer signing keys (JWKS) for ID tokens."""

from __future__ import annotations

import logging
from typing import Any

from joserfc.jwk import ECKey, KeySet, RSAKey

from app.infrastructure.config import OIDCConfig

logger = logging.getLogger(__name__)

type SigningKey = RSAKey | ECKey


class KeyManager:
    def __init__(self, keys: list[tuple[str, SigningKey]]) -> None:
        if not keys:
            raise ValueError("at least one signing key is required")
        self._keys = keys  # (alg, key) — the first RS256 key signs by default

    @classmethod
    def from_config(cls, config: OIDCConfig, *, allow_ephemeral: bool) -> KeyManager:
        keys: list[tuple[str, SigningKey]] = []
        for item in config.issuer_private_keys:
            pem = item.key.get_secret_value()
            key: SigningKey = (
                RSAKey.import_key(pem)
                if item.algorithm == "RS256"
                else ECKey.import_key(pem)
            )
            if not key.is_private:
                raise ValueError(
                    "identity_providers.oidc.jwks keys must be private keys"
                )
            kid = item.key_id or key.thumbprint()
            key = type(key).import_key(
                key.as_dict(private=True),
                {"kid": kid, "alg": item.algorithm, "use": "sig"},
            )
            keys.append((item.algorithm, key))
        if not keys:
            if not allow_ephemeral:
                raise ValueError("identity_providers.oidc.jwks is required")
            logger.warning(
                "[oidc] no issuer keys configured — using an EPHEMERAL RSA key "
                "(ID tokens break on restart; never do this in production)"
            )
            generated = RSAKey.generate_key(2048, private=True)
            generated = RSAKey.import_key(
                generated.as_dict(private=True),
                {"kid": generated.thumbprint(), "alg": "RS256", "use": "sig"},
            )
            keys.append(("RS256", generated))
        if not any(alg == "RS256" for alg, _ in keys):
            raise ValueError("identity_providers.oidc.jwks must include an RS256 key")
        return cls(keys)

    def signing_key(self, alg: str = "RS256") -> tuple[str, SigningKey]:
        for key_alg, key in self._keys:
            if key_alg == alg:
                return key_alg, key
        return self._keys[0]

    @property
    def algorithms(self) -> list[str]:
        return sorted({alg for alg, _ in self._keys})

    def jwks(self) -> dict[str, Any]:
        return {"keys": [key.as_dict(private=False) for _, key in self._keys]}

    def public_key_set(self) -> KeySet:
        return KeySet(
            [type(k).import_key(k.as_dict(private=False)) for _, k in self._keys]
        )

"""Issuer signing keys (JWKS) for ID tokens.

Rotation (``identity_providers.oidc.jwks``, each step a config change + restart):

1. add the new key with ``signing: false`` — it is published in the JWKS but signs
   nothing, so every instance and every relying party's JWKS cache can learn it first;
2. move ``signing: true`` to the new key (``signing: false`` on the old one) — new ID
   tokens use the new ``kid`` while the old key stays published for tokens in flight;
3. remove the old key once the ID token lifespan (plus RP JWKS caching) has passed.

Of the keys with ``signing: true``, the first of each algorithm signs.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from joserfc.jwk import ECKey, KeySet, RSAKey

from app.infrastructure.config import OIDCConfig

logger = logging.getLogger(__name__)

type SigningKey = RSAKey | ECKey


@dataclass(frozen=True)
class IssuerKey:
    algorithm: str
    key: SigningKey
    signing: bool = True  # False: published in the JWKS only (rotation)

    @property
    def kid(self) -> str:
        return str(self.key.kid)


class KeyManager:
    def __init__(self, keys: list[IssuerKey]) -> None:
        if not keys:
            raise ValueError("at least one signing key is required")
        kids = [k.kid for k in keys]
        duplicate = next((kid for kid in kids if kids.count(kid) > 1), None)
        if duplicate is not None:
            raise ValueError(
                f"identity_providers.oidc.jwks: duplicate key_id {duplicate!r}"
            )
        prints = [k.key.thumbprint() for k in keys]
        if len(set(prints)) != len(prints):
            raise ValueError(
                "identity_providers.oidc.jwks: the same key is configured twice"
            )
        if not any(k.signing and k.algorithm == "RS256" for k in keys):
            raise ValueError(
                "identity_providers.oidc.jwks must include an RS256 key with "
                "signing: true"
            )
        self._keys = keys

    @classmethod
    def from_config(cls, config: OIDCConfig, *, allow_ephemeral: bool) -> KeyManager:
        keys: list[IssuerKey] = []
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
            keys.append(IssuerKey(item.algorithm, key, item.signing))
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
            keys.append(IssuerKey("RS256", generated))
        return cls(keys)

    @property
    def keys(self) -> list[IssuerKey]:
        return list(self._keys)

    def signing_key(self, alg: str = "RS256") -> tuple[str, SigningKey]:
        signing = [k for k in self._keys if k.signing]
        chosen = next((k for k in signing if k.algorithm == alg), signing[0])
        return chosen.algorithm, chosen.key

    @property
    def algorithms(self) -> list[str]:
        """Algorithms ID tokens may be signed with (discovery)."""
        return sorted({k.algorithm for k in self._keys if k.signing})

    def jwks(self) -> dict[str, Any]:
        """Every configured key, signing or not: relying parties verify with these."""
        return {"keys": [k.key.as_dict(private=False) for k in self._keys]}

    def public_key_set(self) -> KeySet:
        return KeySet(
            [type(k.key).import_key(k.key.as_dict(private=False)) for k in self._keys]
        )

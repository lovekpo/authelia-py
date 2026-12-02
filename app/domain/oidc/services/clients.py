"""Registered OAuth2 clients (from configuration)."""

from __future__ import annotations

from joserfc.jwk import ECKey, KeySet, RSAKey

from app.infrastructure.config import (
    OIDCClientConfig,
    OIDCClientPublicKeyConfig,
    OIDCConfig,
)


def client_key_set(keys: list[OIDCClientPublicKeyConfig]) -> KeySet:
    imported = []
    for item in keys:
        key_type = ECKey if item.algorithm.startswith("ES") else RSAKey
        key = key_type.import_key(item.key)
        if key.is_private:
            raise ValueError("client public_keys must be public keys")
        params = {"alg": item.algorithm, "use": "sig"}
        if item.key_id:
            params["kid"] = item.key_id
        imported.append(key_type.import_key(key.as_dict(private=False), params))
    return KeySet(imported)


class ClientRegistry:
    # One registry per configuration object (client keys are parsed once).
    _instances: dict[int, ClientRegistry] = {}

    @classmethod
    def for_config(cls, config: OIDCConfig) -> ClientRegistry:
        registry = cls._instances.get(id(config))
        if registry is None or registry._config is not config:
            registry = cls(config)
            cls._instances[id(config)] = registry
        return registry

    def __init__(self, config: OIDCConfig) -> None:
        self._config = config
        self._clients = {c.client_id: c for c in config.clients}
        self._public_keys: dict[str, KeySet] = {}
        for client in config.clients:  # fail at startup, not at the first token call
            if client.public_keys:
                self.public_keys(client.client_id)

    def get(self, client_id: str | None) -> OIDCClientConfig | None:
        return self._clients.get(client_id or "")

    def public_keys(self, client_id: str) -> KeySet:
        """The client's private_key_jwt verification keys (parsed once)."""
        keys = self._public_keys.get(client_id)
        if keys is None:
            client = self._clients[client_id]
            keys = client_key_set(client.public_keys)
            self._public_keys[client_id] = keys
        return keys

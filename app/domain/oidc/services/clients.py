"""Registered OAuth2 clients (from configuration) and client authentication."""

from __future__ import annotations

import base64
import binascii
import logging
from urllib.parse import unquote

from app.domain.oidc.services.errors import InvalidClientError
from app.domain.user.services.password_hashing import (
    UnsupportedHashError,
    verify_secret,
)
from app.infrastructure.config import OIDCClientConfig, OIDCConfig

logger = logging.getLogger(__name__)


class ClientRegistry:
    def __init__(self, config: OIDCConfig) -> None:
        self._clients = {c.client_id: c for c in config.clients}

    def get(self, client_id: str | None) -> OIDCClientConfig | None:
        return self._clients.get(client_id or "")

    def authenticate(
        self,
        authorization: str | None,
        form_client_id: str | None,
        form_client_secret: str | None,
    ) -> OIDCClientConfig:
        """Authenticate the calling client (token/introspection/revocation endpoints).

        Raises ``InvalidClientError`` for unknown clients, wrong secrets and methods the
        client is not registered for — without telling them apart.
        """
        method, client_id, secret = "none", form_client_id, form_client_secret
        if authorization and authorization.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(
                    authorization[6:].strip(), validate=True
                ).decode()
            except (binascii.Error, UnicodeDecodeError) as exc:
                raise InvalidClientError from exc
            raw_id, sep, raw_secret = decoded.partition(":")
            if not sep:
                raise InvalidClientError
            # RFC 6749 §2.3.1: both parts are form-urlencoded before base64.
            client_id, secret, method = (
                unquote(raw_id),
                unquote(raw_secret),
                "client_secret_basic",
            )
            if form_client_id and form_client_id != client_id:
                raise InvalidClientError
        elif form_client_secret:
            method = "client_secret_post"
        client = self.get(client_id)
        if client is None:
            logger.info("oidc: unknown client %r", client_id)
            raise InvalidClientError
        if client.token_endpoint_auth_method != method:
            logger.info(
                "oidc: client %r used %s, registered %s",
                client.client_id,
                method,
                client.token_endpoint_auth_method,
            )
            raise InvalidClientError
        if method != "none":
            try:
                ok = verify_secret(
                    secret or "", client.client_secret.get_secret_value()
                )
            except UnsupportedHashError:
                logger.error(
                    "oidc: client %r has an unsupported secret hash", client_id
                )
                ok = False
            if not ok:
                raise InvalidClientError
        return client

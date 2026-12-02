"""Shared Redis connection pool (sessions, WebAuthn challenges, rate counters).

* ``redis://`` / ``unix://`` — a single server.
* ``rediss://`` — TLS (``REDIS_TLS_*``: CA, client certificate, minimum version).
* ``REDIS_SENTINEL_NODES`` + ``REDIS_SENTINEL_MASTER`` — high availability: the master
  is discovered through Sentinel and connections follow a failover automatically.
  ``REDIS_URL`` still supplies the scheme (TLS), credentials and database index.
* ``memory://`` — an in-process fakeredis server for local development (single
  process only, sessions are lost on restart). Requires the ``memory`` extra.
"""

from __future__ import annotations

import ssl
from collections.abc import AsyncGenerator
from typing import Any
from urllib.parse import unquote, urlsplit

from redis.asyncio import ConnectionPool, Redis
from redis.asyncio.sentinel import Sentinel, SentinelConnectionPool

from app.infrastructure.config import Settings, settings

# Idle connections are pinged before reuse after this many seconds, so a connection
# to a master that was demoted by a failover is noticed instead of failing a request.
REDIS_HEALTH_CHECK_INTERVAL_SECONDS = 30

_TLS_VERSIONS = {"TLS1.2": ssl.TLSVersion.TLSv1_2, "TLS1.3": ssl.TLSVersion.TLSv1_3}


def _uses_tls(config: Settings) -> bool:
    return config.redis_url.lower().startswith("rediss://")


def _tls_kwargs(config: Settings) -> dict[str, Any]:
    options: dict[str, Any] = {
        "ssl_min_version": _TLS_VERSIONS[config.redis_tls_min_version],
    }
    if config.redis_tls_ca_file:
        options["ssl_ca_certs"] = config.redis_tls_ca_file
    if config.redis_tls_cert_file:
        options["ssl_certfile"] = config.redis_tls_cert_file
        options["ssl_keyfile"] = config.redis_tls_key_file
    if config.redis_tls_skip_verify:
        options["ssl_cert_reqs"] = "none"
        options["ssl_check_hostname"] = False
    return options


def _socket_kwargs(config: Settings) -> dict[str, Any]:
    # redis-py defaults to no timeout: a hung (not dead) Redis would block requests
    # forever and fill the pool. Bound every call.
    return {
        "socket_connect_timeout": config.redis_connect_timeout,
        "socket_timeout": config.redis_socket_timeout,
    }


def _memory_pool() -> ConnectionPool:
    try:
        import fakeredis
    except ImportError as exc:  # pragma: no cover - configuration error
        raise RuntimeError(
            "REDIS_URL=memory:// requires the 'memory' extra (fakeredis)"
        ) from exc
    return ConnectionPool(
        server=fakeredis.FakeServer(),
        connection_class=fakeredis.FakeAsyncConnection,
        decode_responses=True,
    )


def _sentinel_pool(config: Settings, common: dict[str, Any]) -> ConnectionPool:
    url = urlsplit(config.redis_url)
    connection: dict[str, Any] = {
        **common,
        "username": unquote(url.username) if url.username else None,
        "password": unquote(url.password) if url.password else None,
        "db": int(url.path.lstrip("/") or 0),
    }
    sentinel_kwargs: dict[str, Any] = {
        **_socket_kwargs(config),
        "username": config.redis_sentinel_username or None,
        "password": config.redis_sentinel_password.get_secret_value() or None,
    }
    if _uses_tls(config):
        connection |= {"ssl": True, **_tls_kwargs(config)}
        sentinel_kwargs |= {"ssl": True, **_tls_kwargs(config)}
    nodes = []
    for node in config.redis_sentinel_nodes:
        host, _, port = node.rpartition(":")
        nodes.append((host.strip("[]"), int(port)))
    sentinel = Sentinel(nodes, sentinel_kwargs=sentinel_kwargs)
    return SentinelConnectionPool(config.redis_sentinel_master, sentinel, **connection)


def build_pool(config: Settings) -> ConnectionPool:
    if config.redis_url.startswith("memory://"):
        return _memory_pool()
    common: dict[str, Any] = {
        "decode_responses": True,
        "max_connections": config.redis_max_connections,
        "health_check_interval": REDIS_HEALTH_CHECK_INTERVAL_SECONDS,
        **_socket_kwargs(config),
    }
    if config.redis_sentinel_nodes:
        return _sentinel_pool(config, common)
    tls = _tls_kwargs(config) if _uses_tls(config) else {}
    return ConnectionPool.from_url(config.redis_url, **common, **tls)


redis_pool = build_pool(settings)


async def get_redis() -> AsyncGenerator[Redis]:
    """FastAPI dependency: a client borrowing from the shared pool."""
    async with Redis(connection_pool=redis_pool) as client:
        yield client

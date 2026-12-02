"""Operational infrastructure: Redis pool variants, logging, gunicorn worker."""

from __future__ import annotations

import io
import json
import logging
import ssl
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError
from redis.asyncio.connection import SSLConnection
from redis.asyncio.sentinel import SentinelConnectionPool, SentinelManagedSSLConnection

from app.infrastructure.config import LogConfig, Settings
from app.infrastructure.log import (
    build_formatter,
    build_handlers,
    configure_logging,
    format_file_path,
)
from app.infrastructure.redis import build_pool

# --- Redis --------------------------------------------------------------------------


def test_plain_redis_pool() -> None:
    pool = build_pool(Settings(redis_url="redis://cache:6379/1"))
    assert pool.connection_kwargs["host"] == "cache"
    assert pool.connection_kwargs["db"] == 1
    assert pool.connection_kwargs["socket_timeout"] == 3.0
    assert pool.max_connections == 100


def test_tls_pool() -> None:
    pool = build_pool(
        Settings(
            redis_url="rediss://:secret@cache:6380/0",
            redis_tls_ca_file="/etc/ssl/redis-ca.pem",
            redis_tls_cert_file="/etc/ssl/client.pem",
            redis_tls_key_file="/etc/ssl/client.key",
            redis_tls_min_version="TLS1.3",
        )
    )
    kwargs = pool.connection_kwargs
    assert pool.connection_class is SSLConnection
    assert kwargs["ssl_ca_certs"] == "/etc/ssl/redis-ca.pem"
    assert kwargs["ssl_certfile"] == "/etc/ssl/client.pem"
    assert kwargs["ssl_min_version"] is ssl.TLSVersion.TLSv1_3
    assert "ssl_cert_reqs" not in kwargs  # verification stays on by default


def test_tls_skip_verify() -> None:
    pool = build_pool(Settings(redis_url="rediss://cache", redis_tls_skip_verify=True))
    assert pool.connection_kwargs["ssl_cert_reqs"] == "none"
    assert pool.connection_kwargs["ssl_check_hostname"] is False


def test_sentinel_pool() -> None:
    pool = build_pool(
        Settings(
            redis_url="rediss://app:p%40ss@ignored/2",
            redis_sentinel_nodes="sentinel-1:26379, sentinel-2:26379",
            redis_sentinel_master="authelia",
            redis_sentinel_password="sentinel-secret",
            redis_tls_ca_file="/etc/ssl/ca.pem",
        )
    )
    assert isinstance(pool, SentinelConnectionPool)
    assert pool.service_name == "authelia"
    assert pool.connection_class is SentinelManagedSSLConnection
    assert pool.connection_kwargs["username"] == "app"
    assert pool.connection_kwargs["password"] == "p@ss"
    assert pool.connection_kwargs["db"] == 2
    sentinels = pool.sentinel_manager.sentinels
    assert [s.connection_pool.connection_kwargs["host"] for s in sentinels] == [
        "sentinel-1",
        "sentinel-2",
    ]
    node = sentinels[0].connection_pool
    assert node.connection_kwargs["password"] == "sentinel-secret"
    assert node.connection_kwargs["ssl_ca_certs"] == "/etc/ssl/ca.pem"


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"redis_sentinel_nodes": "s1:26379"}, "must be set together"),
        ({"redis_sentinel_master": "m"}, "must be set together"),
        (
            {"redis_sentinel_nodes": "s1", "redis_sentinel_master": "m"},
            "expected host:port",
        ),
        ({"redis_tls_ca_file": "/ca.pem"}, "require a rediss://"),
        (
            {"redis_url": "rediss://x", "redis_tls_cert_file": "/c.pem"},
            "go together",
        ),
        ({"redis_url": "http://x"}, "must use redis://"),
    ],
)
def test_redis_validation(overrides: dict, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Settings(**{"redis_url": "redis://cache", **overrides})


def test_memory_redis_refused_in_production() -> None:
    with pytest.raises(ValidationError, match="memory://"):
        Settings(
            app_env="production",
            redis_url="memory://",
            storage_encryption_key="k" * 32,
            session={
                "cookies": [
                    {
                        "domain": "example.com",
                        "authelia_url": "https://auth.example.com",
                    }
                ]
            },
            identity_providers={},
        )


# --- logging ------------------------------------------------------------------------

NOW = datetime(2026, 12, 2, 9, 30, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        ("/var/log/authelia.log", "/var/log/authelia.log"),
        ("/var/log/authelia.%d.log", "/var/log/authelia.2026-12-02T09:30:00Z.log"),
        (
            "/var/log/authelia.{datetime}.log",
            "/var/log/authelia.2026-12-02T09:30:00Z.log",
        ),
        (
            "/var/log/authelia.{datetime:%Y-%m-%d}.log",
            "/var/log/authelia.2026-12-02.log",
        ),
    ],
)
def test_format_file_path(template: str, expected: str) -> None:
    assert format_file_path(template, NOW) == expected


def _render(config: LogConfig, record: logging.LogRecord) -> str:
    return build_formatter(config).format(record)


def _record(msg: str = "hello %s", *args: object) -> logging.LogRecord:
    return logging.LogRecord("app.test", logging.WARNING, __file__, 1, msg, args, None)


def test_json_format() -> None:
    line = _render(LogConfig(format="json"), _record("hello %s", "world"))
    payload = json.loads(line)
    assert payload["level"] == "WARNING"
    assert payload["logger"] == "app.test"
    assert payload["message"] == "hello world"
    assert "timestamp" in payload


def test_json_format_without_timestamp() -> None:
    payload = json.loads(
        _render(LogConfig(format="json", disable_timestamp=True), _record())
    )
    assert "timestamp" not in payload


def test_text_format_without_timestamp() -> None:
    line = _render(LogConfig(disable_timestamp=True), _record("plain"))
    assert line == "WARNING app.test plain"


def test_handlers(tmp_path: Path) -> None:
    stdout_only = build_handlers(LogConfig())
    assert [type(h).__name__ for h in stdout_only] == ["StreamHandler"]
    file_only = build_handlers(LogConfig(file_path=str(tmp_path / "a.log")))
    assert [type(h).__name__ for h in file_only] == ["WatchedFileHandler"]
    both = build_handlers(
        LogConfig(file_path=str(tmp_path / "b.log"), keep_stdout=True)
    )
    assert [type(h).__name__ for h in both] == ["WatchedFileHandler", "StreamHandler"]
    for handler in (*file_only, *both):
        handler.close()


def test_configure_logging_routes_server_loggers(tmp_path: Path) -> None:
    root = logging.getLogger()
    saved = (list(root.handlers), root.level)
    uvicorn_access = logging.getLogger("uvicorn.access")
    uvicorn_access.addHandler(logging.StreamHandler(io.StringIO()))
    uvicorn_access.propagate = False
    log_file = tmp_path / "authelia.log"
    try:
        configure_logging(LogConfig(format="json", file_path=str(log_file)))
        uvicorn_access.warning("GET /api/health 200")
        for handler in root.handlers:
            handler.flush()
        payload = json.loads(log_file.read_text().strip().splitlines()[-1])
        assert payload["logger"] == "uvicorn.access"
        assert uvicorn_access.handlers == []
        assert uvicorn_access.propagate is True
        # Idempotent: a second call replaces (and closes) our own handlers.
        configure_logging(LogConfig(file_path=str(log_file)))
        assert len(root.handlers) == 1
    finally:
        for handler in list(root.handlers):
            root.removeHandler(handler)
            handler.close()
        for handler in saved[0]:
            root.addHandler(handler)
        root.setLevel(saved[1])


# --- gunicorn -----------------------------------------------------------------------


def test_gunicorn_worker_does_not_trust_forwarded_headers() -> None:
    from app.entrypoints import gunicorn_conf

    assert gunicorn_conf.AutheliaUvicornWorker.CONFIG_KWARGS["proxy_headers"] is False
    assert gunicorn_conf.worker_class.endswith("AutheliaUvicornWorker")

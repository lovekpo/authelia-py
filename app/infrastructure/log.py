"""Process-wide logging setup (``log`` section): text or JSON, stdout and/or a file.

Server loggers (uvicorn, gunicorn) are routed through the same root handlers so every
line has one format — important for JSON log pipelines.
"""

from __future__ import annotations

import logging
import re
import sys
from datetime import UTC, datetime
from logging.handlers import WatchedFileHandler
from pathlib import Path

from pythonjsonlogger.json import JsonFormatter

from app.infrastructure.config import LogConfig

_TEXT_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
_TEXT_FORMAT_NO_TIME = "%(levelname)s %(name)s %(message)s"
_JSON_FIELDS = ["levelname", "name", "message"]
_JSON_RENAME = {"levelname": "level", "name": "logger"}
_SERVER_LOGGERS = (
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
    "gunicorn",
    "gunicorn.error",
    "gunicorn.access",
)
_ACCESS_LOGGERS = ("uvicorn.access", "gunicorn.access")
# Query parameters that carry a credential: emailed reset/revoke tokens, one-time-code
# ids, OAuth codes and tokens. Access logs keep the request line, not these values.
_SENSITIVE_QUERY = re.compile(
    r"([?&](?:token|id|code|access_token|refresh_token|id_token|client_secret"
    r"|client_assertion|request_uri|password)=)[^&\s\"]*",
    re.IGNORECASE,
)


class RedactQueryFilter(logging.Filter):
    """Replaces credential-bearing query values in access log lines."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = _SENSITIVE_QUERY.sub(r"\1[REDACTED]", message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        return True


_PLACEHOLDER = re.compile(r"%d|\{datetime(?::([^}]+))?\}")
_DEFAULT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_HANDLER_MARK = "_authelia_py_handler"


def format_file_path(template: str, now: datetime | None = None) -> str:
    """Replace the first ``%d`` / ``{datetime[:fmt]}`` with ``now`` (UTC)."""
    match = _PLACEHOLDER.search(template)
    if match is None:
        return template
    moment = now or datetime.now(UTC)
    stamp = moment.strftime(match.group(1) or _DEFAULT_TIME_FORMAT)
    return template[: match.start()] + stamp + template[match.end() :]


def build_formatter(config: LogConfig) -> logging.Formatter:
    if config.format == "json":
        return JsonFormatter(
            _JSON_FIELDS,
            rename_fields=_JSON_RENAME,
            timestamp=not config.disable_timestamp,
        )
    return logging.Formatter(
        _TEXT_FORMAT_NO_TIME if config.disable_timestamp else _TEXT_FORMAT
    )


def build_handlers(config: LogConfig) -> list[logging.Handler]:
    handlers: list[logging.Handler] = []
    if config.file_path:
        path = Path(format_file_path(config.file_path))
        # WatchedFileHandler reopens the file when logrotate moves it (no restart).
        handlers.append(WatchedFileHandler(path, encoding="utf-8"))
    if not config.file_path or config.keep_stdout:
        handlers.append(logging.StreamHandler(sys.stdout))
    return handlers


def configure_logging(config: LogConfig) -> None:
    """Idempotent: replaces handlers installed by a previous call (or basicConfig)."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
        if getattr(handler, _HANDLER_MARK, False):
            handler.close()
    formatter = build_formatter(config)
    for handler in build_handlers(config):
        handler.setFormatter(formatter)
        setattr(handler, _HANDLER_MARK, True)
        root.addHandler(handler)
    root.setLevel(getattr(logging, config.level.upper()))
    for name in _SERVER_LOGGERS:
        server_logger = logging.getLogger(name)
        server_logger.handlers.clear()
        server_logger.propagate = True
    for name in _ACCESS_LOGGERS:
        access_logger = logging.getLogger(name)
        if not any(isinstance(f, RedactQueryFilter) for f in access_logger.filters):
            access_logger.addFilter(RedactQueryFilter())

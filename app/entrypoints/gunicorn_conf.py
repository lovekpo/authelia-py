"""gunicorn configuration (``gunicorn -c python:app.entrypoints.gunicorn_conf app.main:app``).

* Workers are uvicorn workers with uvicorn's own ``X-Forwarded-For`` handling switched
  off: the application resolves the client address itself against
  ``server.trusted_proxies``. (uvicorn with ``--forwarded-allow-ips='*'`` would take the
  left-most, client-controlled hop and let anyone spoof their IP past regulation,
  rate limits and network rules.)
* The master process logs through the same ``log`` configuration as the app.
"""

from __future__ import annotations

import os
from typing import Any

from uvicorn_worker import UvicornWorker

from app.infrastructure.config import settings
from app.infrastructure.log import configure_logging


class AutheliaUvicornWorker(UvicornWorker):
    CONFIG_KWARGS: dict[str, Any] = {
        **UvicornWorker.CONFIG_KWARGS,
        "proxy_headers": False,
    }


bind = f"{settings.server.host}:{settings.server.port}"
workers = int(os.environ.get("GUNICORN_WORKERS", "2"))
worker_class = "app.entrypoints.gunicorn_conf.AutheliaUvicornWorker"


def on_starting(server: Any) -> None:  # noqa: ARG001 - gunicorn hook signature
    configure_logging(settings.log)

"""CSRF guard for the JSON API: state-changing calls must be ``application/json``.

The JSON API has no CSRF token; it relies on the session cookie's SameSite attribute
and on browsers refusing to send a cross-origin ``application/json`` request without a
CORS preflight (which this server never grants for ``/api/v1``). That only holds if the
API actually insists on the content type: FastAPI validates the type of a JSON *body*,
but an endpoint without one (start an elevation, delete a device) would accept a plain
form post. SameSite does not cover sibling subdomains — the protected apps themselves
are "same-site" — nor ``same_site: none``.

The forward-auth endpoints are called by the reverse proxy with the original request's
method and are excluded.
"""

from __future__ import annotations

import json

from starlette.types import ASGIApp, Receive, Scope, Send

API_PREFIX = "/api/v1/"
_EXCLUDED_PREFIX = "/api/v1/authz/"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_BODY = json.dumps({"detail": "Content-Type must be application/json."}).encode()


def _is_json(content_type: bytes) -> bool:
    media_type = content_type.split(b";", 1)[0].strip().lower()
    return media_type == b"application/json"


class JSONOnlyMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "http"
            and scope["method"] not in _SAFE_METHODS
            and scope["path"].startswith(API_PREFIX)
            and not scope["path"].startswith(_EXCLUDED_PREFIX)
        ):
            content_type = dict(scope["headers"]).get(b"content-type", b"")
            if not _is_json(content_type):
                await send(
                    {
                        "type": "http.response.start",
                        "status": 415,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(_BODY)).encode()),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": _BODY})
                return
        await self.app(scope, receive, send)

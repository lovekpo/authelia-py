"""Deliver an authorization response per ``response_mode`` (OAuth 2.0 Multiple
Response Type Encoding Practices, OAuth 2.0 Form Post Response Mode).
"""

from __future__ import annotations

from urllib.parse import urlencode, urlsplit, urlunsplit

from fastapi import Request, Response
from fastapi.responses import RedirectResponse

from app.domain.oidc.schemas.oidc import AuthorizationResponseSchema
from app.domain.oidc.services.authorize_service import append_query
from app.entrypoints.web.rendering import render

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def deliver(
    request: Request, response: AuthorizationResponseSchema, status_code: int = 302
) -> Response:
    if response.mode == "form_post" and response.params:
        page = render(
            request,
            "web/oidc_form_post.html",
            {"redirect_uri": response.redirect_uri, "params": response.params},
        )
        page.headers.update(_NO_STORE)
        return page
    if response.mode == "fragment" and response.params:
        parts = urlsplit(response.redirect_uri)
        target = urlunsplit(
            (
                parts.scheme,
                parts.netloc,
                parts.path,
                parts.query,
                urlencode(response.params),
            )
        )
    else:
        target = append_query(response.redirect_uri, response.params)
    return RedirectResponse(target, status_code=status_code)

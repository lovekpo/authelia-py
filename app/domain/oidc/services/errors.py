"""OAuth 2.0 / OIDC protocol errors (RFC 6749 §4.1.2.1 / §5.2, OIDC Core §3.1.2.6).

Framework-free: the entrypoints render them as JSON, redirects or an error page.
``redirectable`` is False until client_id and redirect_uri are validated — before that
an error must never be sent to the (untrusted) redirect_uri.
"""

from __future__ import annotations

from typing import ClassVar


class OAuth2Error(Exception):
    error: ClassVar[str] = "server_error"
    status_code: ClassVar[int] = 400
    default_description: ClassVar[str] = "The request could not be processed."

    def __init__(
        self, description: str | None = None, *, redirectable: bool = True
    ) -> None:
        self.description = description or self.default_description
        self.redirectable = redirectable
        # Set by the authorization endpoint once the client's redirect_uri is validated:
        # the error is then delivered to the client (an AuthorizationResponseSchema).
        self.response: object | None = None
        super().__init__(f"{self.error}: {self.description}")


class InvalidRequestError(OAuth2Error):
    error = "invalid_request"
    default_description = "The request is missing a required parameter or is malformed."


class InvalidRequestURIError(OAuth2Error):
    error = "invalid_request_uri"
    default_description = "The request_uri is invalid, expired or already used."


class InvalidClientError(OAuth2Error):
    error = "invalid_client"
    status_code = 401
    default_description = "Client authentication failed."


class InvalidGrantError(OAuth2Error):
    error = "invalid_grant"
    default_description = (
        "The provided authorization grant is invalid, expired or revoked."
    )


class UnauthorizedClientError(OAuth2Error):
    error = "unauthorized_client"
    default_description = "The client is not authorized to use this grant type."


class UnsupportedGrantTypeError(OAuth2Error):
    error = "unsupported_grant_type"
    default_description = "The grant type is not supported."


class UnsupportedResponseTypeError(OAuth2Error):
    error = "unsupported_response_type"
    default_description = "The response type is not supported."


class InvalidScopeError(OAuth2Error):
    error = "invalid_scope"
    default_description = (
        "The requested scope is invalid or not allowed for this client."
    )


class AccessDeniedError(OAuth2Error):
    error = "access_denied"
    status_code = 403
    default_description = "The resource owner denied the request."


class LoginRequiredError(OAuth2Error):
    error = "login_required"
    default_description = "The user must authenticate."


class ConsentRequiredError(OAuth2Error):
    error = "consent_required"
    default_description = "The user must consent."


class InvalidTokenError(OAuth2Error):
    error = "invalid_token"
    status_code = 401
    default_description = "The access token is invalid, expired or revoked."


class InsufficientScopeError(OAuth2Error):
    error = "insufficient_scope"
    status_code = 403
    default_description = "The access token lacks the required scope."


class ServerError(OAuth2Error):
    error = "server_error"
    status_code = 500

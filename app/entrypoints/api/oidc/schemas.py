from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from app.domain.oidc.schemas.oidc import (
    IntrospectionSchema,
    IssuedTokensSchema,
    PushedRequestSchema,
)


class DiscoveryResponseSchema(BaseModel):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    introspection_endpoint: str
    revocation_endpoint: str
    pushed_authorization_request_endpoint: str
    require_pushed_authorization_requests: bool
    response_types_supported: list[str]
    response_modes_supported: list[str]
    grant_types_supported: list[str]
    subject_types_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    scopes_supported: list[str]
    claims_supported: list[str]
    code_challenge_methods_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    token_endpoint_auth_signing_alg_values_supported: list[str]
    introspection_endpoint_auth_methods_supported: list[str]
    revocation_endpoint_auth_methods_supported: list[str]
    prompt_values_supported: list[str]
    request_parameter_supported: bool = False
    request_uri_parameter_supported: bool = False
    authorization_response_iss_parameter_supported: bool = True
    claims_parameter_supported: bool = False


class JWKSResponseSchema(BaseModel):
    keys: list[dict[str, Any]]


class TokenResponseSchema(IssuedTokensSchema):
    pass


class IntrospectionResponseSchema(IntrospectionSchema):
    pass


class PushedRequestResponseSchema(PushedRequestSchema):
    pass

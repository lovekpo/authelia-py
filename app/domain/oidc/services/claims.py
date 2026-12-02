"""Claims released to clients (ID token and userinfo) for the granted scopes.

* Standard scopes (``profile``, ``email``, ``groups``) release their standard claims
  in both the ID token and userinfo.
* Custom scopes (``identity_providers.oidc.scopes``) release their listed claims in
  userinfo; the client's ``claims_policy.id_token`` lists those also put in the ID token.
* A claim's value comes from the user attribute named in the client's
  ``claims_policy.custom_claims``, else from the attribute named like the claim
  (standard: ``username``, ``display_name``, ``email``, ``emails``, ``groups``; or an
  extra attribute from the authentication backend). Empty values are omitted.
"""

from __future__ import annotations

from typing import Any

from app.domain.user.schemas.user import UserDetailsSchema
from app.infrastructure.config import (
    STANDARD_SCOPES,
    OIDCClaimsPolicyConfig,
    OIDCClientConfig,
    OIDCConfig,
)

STANDARD_CLAIMS = [
    "name",
    "preferred_username",
    "email",
    "email_verified",
    "alt_emails",
    "groups",
]
# Standard claim names usable in custom scopes, and the attribute behind each.
_STANDARD_CLAIM_ATTRIBUTES = {
    "name": "display_name",
    "preferred_username": "username",
    "email": "email",
    "alt_emails": "emails",
    "groups": "groups",
}


def build_claims(scopes: list[str], user: UserDetailsSchema) -> dict[str, Any]:
    """Standard claims released for the granted scopes."""
    claims: dict[str, Any] = {}
    if "profile" in scopes:
        claims["name"] = user.display_name
        claims["preferred_username"] = user.username
    if "email" in scopes and user.emails:
        claims["email"] = user.emails[0]
        claims["email_verified"] = True
        if len(user.emails) > 1:
            claims["alt_emails"] = user.emails[1:]
    if "groups" in scopes:
        claims["groups"] = list(user.groups)
    return claims


def _empty(value: Any) -> bool:
    return value is None or value == "" or value == []


class ClaimsResolver:
    def __init__(self, config: OIDCConfig) -> None:
        self._config = config

    @property
    def custom_scopes(self) -> list[str]:
        return sorted(self._config.scopes)

    @property
    def custom_claims(self) -> list[str]:
        names = {c for s in self._config.scopes.values() for c in s.claims}
        return sorted(names - set(STANDARD_CLAIMS))

    def user_scopes(self) -> set[str]:
        """Scopes that only make sense for a user (not for client_credentials)."""
        return set(STANDARD_SCOPES) | set(self._config.scopes)

    def _policy(self, client: OIDCClientConfig | None) -> OIDCClaimsPolicyConfig | None:
        if client is None or not client.claims_policy:
            return None
        return self._config.claims_policies.get(client.claims_policy)

    def _custom(
        self,
        scopes: list[str],
        user: UserDetailsSchema,
        policy: OIDCClaimsPolicyConfig | None,
    ) -> dict[str, Any]:
        claims: dict[str, Any] = {}
        for scope in scopes:
            definition = self._config.scopes.get(scope)
            if definition is None:
                continue
            for claim in definition.claims:
                if policy is not None and claim in policy.custom_claims:
                    attribute = policy.custom_claims[claim].attribute
                else:
                    attribute = _STANDARD_CLAIM_ATTRIBUTES.get(claim, claim)
                value = user.attribute(attribute)
                if not _empty(value):
                    claims[claim] = value
        return claims

    def id_token_claims(
        self,
        client: OIDCClientConfig | None,
        scopes: list[str],
        user: UserDetailsSchema,
    ) -> dict[str, Any]:
        policy = self._policy(client)
        claims = build_claims(scopes, user)
        if policy is not None and policy.id_token:
            custom = self._custom(scopes, user, policy)
            claims.update({k: v for k, v in custom.items() if k in policy.id_token})
        return claims

    def userinfo_claims(
        self,
        client: OIDCClientConfig | None,
        scopes: list[str],
        user: UserDetailsSchema,
    ) -> dict[str, Any]:
        return {
            **build_claims(scopes, user),
            **self._custom(scopes, user, self._policy(client)),
        }

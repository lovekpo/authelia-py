from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class UserDetailsSchema(BaseModel):
    """A user as described by the authentication backend (file or LDAP)."""

    model_config = ConfigDict(frozen=True)

    username: str
    display_name: str = ""
    emails: list[str] = []
    groups: list[str] = []
    # Configured extra attributes (typed), e.g. {"department": "R&D"}.
    extra: dict[str, Any] = {}

    @property
    def email(self) -> str:
        return self.emails[0] if self.emails else ""

    def attribute(self, name: str) -> Any:
        """A standard (username, display_name, email, emails, groups) or extra value."""
        match name:
            case "username":
                return self.username
            case "display_name":
                return self.display_name
            case "email":
                return self.email or None
            case "emails":
                return list(self.emails)
            case "groups":
                return list(self.groups)
            case _:
                return self.extra.get(name)


class PasswordPolicySchema(BaseModel):
    """Effective password policy, published to the portal for client-side hints."""

    mode: str  # "disabled" | "standard" | "zxcvbn"
    min_length: int = 0
    max_length: int = 0
    min_score: int = 0
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_number: bool = False
    require_special: bool = False

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class UserDetailsSchema(BaseModel):
    """A user as described by the authentication backend (file or LDAP)."""

    model_config = ConfigDict(frozen=True)

    username: str
    display_name: str = ""
    emails: list[str] = []
    groups: list[str] = []

    @property
    def email(self) -> str:
        return self.emails[0] if self.emails else ""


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

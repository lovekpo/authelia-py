from __future__ import annotations

import string

from zxcvbn import zxcvbn

from app.domain.user.schemas.user import PasswordPolicySchema
from app.infrastructure.config import PasswordPolicyConfig
from app.infrastructure.exceptions import ValidationError


class PasswordPolicyError(ValidationError):
    default_message = (
        "Your supplied password does not meet the password policy requirements."
    )


class PasswordPolicyService:
    def __init__(self, config: PasswordPolicyConfig) -> None:
        self._config = config

    def describe(self) -> PasswordPolicySchema:
        std, zx = self._config.standard, self._config.zxcvbn
        if std.enabled:
            return PasswordPolicySchema(
                mode="standard",
                min_length=std.min_length,
                max_length=std.max_length,
                require_uppercase=std.require_uppercase,
                require_lowercase=std.require_lowercase,
                require_number=std.require_number,
                require_special=std.require_special,
            )
        if zx.enabled:
            return PasswordPolicySchema(mode="zxcvbn", min_score=zx.min_score)
        return PasswordPolicySchema(mode="disabled")

    def validate(self, password: str, user_inputs: list[str] | None = None) -> None:
        """Raise ``PasswordPolicyError`` when ``password`` violates the policy."""
        if not password:
            raise PasswordPolicyError("Password must not be empty.")
        std, zx = self._config.standard, self._config.zxcvbn
        if std.enabled:
            problems = []
            if len(password) < std.min_length:
                problems.append(f"at least {std.min_length} characters")
            if std.max_length and len(password) > std.max_length:
                problems.append(f"at most {std.max_length} characters")
            if std.require_uppercase and not any(c.isupper() for c in password):
                problems.append("an uppercase letter")
            if std.require_lowercase and not any(c.islower() for c in password):
                problems.append("a lowercase letter")
            if std.require_number and not any(c.isdigit() for c in password):
                problems.append("a number")
            if std.require_special and not any(
                c in string.punctuation or c.isspace() for c in password
            ):
                problems.append("a special character")
            if problems:
                raise PasswordPolicyError(
                    "Password requires " + ", ".join(problems) + "."
                )
        elif zx.enabled:
            # zxcvbn only looks at the first 72 characters for performance.
            result = zxcvbn(password[:72], user_inputs=user_inputs or [])
            if result["score"] < zx.min_score:
                raise PasswordPolicyError("Password is too weak.")

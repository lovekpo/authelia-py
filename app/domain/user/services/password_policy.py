from __future__ import annotations

import string

from zxcvbn import zxcvbn

from app.domain.user.schemas.user import PasswordPolicySchema
from app.infrastructure.config import PasswordPolicyConfig
from app.infrastructure.exceptions import ValidationError
from app.infrastructure.i18n import N_, gettext

type Problem = tuple[str, dict[str, object]]


class PasswordPolicyError(ValidationError):
    default_message = N_(
        "Your supplied password does not meet the password policy requirements."
    )

    def __init__(
        self, message: str | None = None, *, problems: list[Problem] | None = None
    ) -> None:
        # One sentence per unmet requirement, each its own gettext id.
        self.problems = problems or ([(message, {})] if message else [])
        super().__init__(" ".join(m % p if p else m for m, p in self.problems) or None)

    def localized(self) -> str:
        if not self.problems:
            return super().localized()
        return " ".join(gettext(m, **p) for m, p in self.problems)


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
            raise PasswordPolicyError(N_("Password must not be empty."))
        std, zx = self._config.standard, self._config.zxcvbn
        if std.enabled:
            problems: list[Problem] = []
            if len(password) < std.min_length:
                problems.append(
                    (
                        N_("Password must be at least %(count)s characters."),
                        {"count": std.min_length},
                    )
                )
            if std.max_length and len(password) > std.max_length:
                problems.append(
                    (
                        N_("Password must be at most %(count)s characters."),
                        {"count": std.max_length},
                    )
                )
            if std.require_uppercase and not any(c.isupper() for c in password):
                problems.append((N_("Password must contain an uppercase letter."), {}))
            if std.require_lowercase and not any(c.islower() for c in password):
                problems.append((N_("Password must contain a lowercase letter."), {}))
            if std.require_number and not any(c.isdigit() for c in password):
                problems.append((N_("Password must contain a number."), {}))
            if std.require_special and not any(
                c in string.punctuation or c.isspace() for c in password
            ):
                problems.append((N_("Password must contain a special character."), {}))
            if problems:
                raise PasswordPolicyError(problems=problems)
        elif zx.enabled:
            # zxcvbn only looks at the first 72 characters for performance.
            result = zxcvbn(password[:72], user_inputs=user_inputs or [])
            if result["score"] < zx.min_score:
                raise PasswordPolicyError(N_("Password is too weak."))

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from app.infrastructure.config import (
    AccessControlRuleConfig,
    OIDCClientConfig,
    Settings,
    parse_duration,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("90", timedelta(seconds=90)),
        (30, timedelta(seconds=30)),
        ("1h30m", timedelta(hours=1, minutes=30)),
        ("5 minutes", timedelta(minutes=5)),
        ("2d", timedelta(days=2)),
        ("1M", timedelta(days=30)),
        ("1w", timedelta(weeks=1)),
    ],
)
def test_parse_duration(raw: object, expected: timedelta) -> None:
    assert parse_duration(raw) == expected


def test_invalid_duration() -> None:
    with pytest.raises(ValueError):
        parse_duration("5 parsecs")


def test_rule_requires_domain() -> None:
    with pytest.raises(ValidationError):
        AccessControlRuleConfig.model_validate({"policy": "one_factor"})


def test_bypass_rule_cannot_have_subject() -> None:
    with pytest.raises(ValidationError):
        AccessControlRuleConfig.model_validate(
            {"domain": "a.example.com", "policy": "bypass", "subject": "user:john"}
        )


def test_subject_normalisation() -> None:
    rule = AccessControlRuleConfig.model_validate(
        {
            "domain": "a.example.com",
            "policy": "one_factor",
            "subject": ["user:john", ["group:a", "group:b"]],
        }
    )
    assert rule.subject == [["user:john"], ["group:a", "group:b"]]


def test_oidc_client_defaults() -> None:
    public = OIDCClientConfig.model_validate(
        {"client_id": "spa", "public": True, "redirect_uris": ["https://a/cb"]}
    )
    assert public.token_endpoint_auth_method == "none"
    assert public.consent_mode == "explicit"
    confidential = OIDCClientConfig.model_validate(
        {
            "client_id": "app",
            "client_secret": "secret",
            "redirect_uris": ["https://a/cb"],
            "pre_configured_consent_duration": "1w",
        }
    )
    assert confidential.token_endpoint_auth_method == "client_secret_basic"
    assert confidential.consent_mode == "pre-configured"
    with pytest.raises(ValidationError):
        OIDCClientConfig.model_validate(
            {"client_id": "x", "redirect_uris": ["https://a"]}
        )


def test_production_requires_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STORAGE_ENCRYPTION_KEY", raising=False)
    with pytest.raises(ValidationError, match="STORAGE_ENCRYPTION_KEY"):
        Settings(app_env="production", storage_encryption_key="")

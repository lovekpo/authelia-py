from __future__ import annotations

from pathlib import Path

import pytest

from app.domain.user.services.password_hashing import (
    PasswordTooLongError,
    UnsupportedHashError,
    hash_password,
    verify_password,
    verify_secret,
)
from app.domain.user.services.password_policy import (
    PasswordPolicyError,
    PasswordPolicyService,
)
from app.infrastructure.config import PasswordHashingConfig, PasswordPolicyConfig


@pytest.mark.parametrize("algorithm", ["argon2", "bcrypt", "pbkdf2", "scrypt"])
def test_round_trip(algorithm: str) -> None:
    config = PasswordHashingConfig(
        algorithm=algorithm,  # type: ignore[arg-type]
        argon2_time_cost=1,
        argon2_memory_cost=8192,
        bcrypt_cost=10,
        pbkdf2_iterations=1000,
    )
    encoded = hash_password("correct horse", config)
    assert verify_password("correct horse", encoded)
    assert not verify_password("wrong horse", encoded)


def test_pbkdf2_adapted_base64_layout() -> None:
    """``$pbkdf2-sha512$<rounds>$<salt>$<digest>`` with passlib's adapted base64
    (standard alphabet, ``+`` → ``.``, no padding), built independently here."""
    import base64
    import hashlib

    salt = bytes(range(16))
    digest = hashlib.pbkdf2_hmac("sha512", b"password", salt, 1000)

    def ab64(data: bytes) -> str:
        return base64.b64encode(data).decode().rstrip("=").replace("+", ".")

    encoded = f"$pbkdf2-sha512$1000${ab64(salt)}${ab64(digest)}"
    assert verify_password("password", encoded)
    assert not verify_password("Password", encoded)


def test_unknown_scheme() -> None:
    with pytest.raises(UnsupportedHashError):
        verify_password("x", "$md5$abc")
    with pytest.raises(UnsupportedHashError):
        verify_password("x", "plain")


def test_verify_secret_plain_and_hashed() -> None:
    assert verify_secret("s3cret", "s3cret")
    assert not verify_secret("s3cret", "other")
    assert verify_secret("s3cret", "$plaintext$s3cret")


def test_standard_policy() -> None:
    policy = PasswordPolicyService(
        PasswordPolicyConfig.model_validate(
            {"standard": {"enabled": True, "min_length": 10, "require_number": True}}
        )
    )
    policy.validate("abcdefghij1")
    with pytest.raises(PasswordPolicyError):
        policy.validate("short1")
    with pytest.raises(PasswordPolicyError):
        policy.validate("abcdefghijk")


def test_zxcvbn_policy() -> None:
    policy = PasswordPolicyService(
        PasswordPolicyConfig.model_validate(
            {"zxcvbn": {"enabled": True, "min_score": 3}}
        )
    )
    policy.validate("correct-horse-battery-staple-91")
    with pytest.raises(PasswordPolicyError):
        policy.validate("password")


# Test vectors from the SHA-crypt specification (Ulrich Drepper).
@pytest.mark.parametrize(
    "encoded",
    [
        "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
        "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA",
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBF"
        "dcbYEdFCoEOfaS35inz1",
    ],
)
def test_sha2crypt_spec_vectors(encoded: str) -> None:
    assert verify_password("Hello world!", encoded)
    assert not verify_password("Hello world?", encoded)


@pytest.mark.parametrize("variant", ["sha256", "sha512"])
def test_sha2crypt_hash_round_trip(variant: str) -> None:
    config = PasswordHashingConfig(
        algorithm="sha2crypt", sha2crypt_variant=variant, sha2crypt_iterations=5000
    )
    encoded = hash_password("correct horse", config)
    assert encoded.startswith("$5$" if variant == "sha256" else "$6$")
    assert verify_password("correct horse", encoded)
    assert not verify_password("wrong horse", encoded)


def test_sha2crypt_malformed() -> None:
    with pytest.raises(UnsupportedHashError):
        verify_password("x", "$6$rounds=notanumber$salt$hash")


def test_bcrypt_checks_only_the_first_72_bytes() -> None:
    """bcrypt ignores everything past 72 bytes; bcrypt>=5 raises instead of
    truncating, which must not turn a long password into a backend failure."""
    import bcrypt

    password = "p" * 80
    encoded = bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=4)).decode()
    assert verify_password(password, encoded)
    assert verify_password("p" * 72, encoded)
    assert not verify_password("q" + "p" * 79, encoded)
    assert not verify_password("p" * 71, encoded)


def test_bcrypt_refuses_to_hash_more_than_72_bytes() -> None:
    config = PasswordHashingConfig(algorithm="bcrypt", bcrypt_cost=10)
    assert verify_password("p" * 72, hash_password("p" * 72, config))
    with pytest.raises(PasswordTooLongError):
        hash_password("p" * 73, config)
    with pytest.raises(PasswordTooLongError):  # 25 Hangul syllables = 75 UTF-8 bytes
        hash_password("가" * 25, config)


async def test_reset_password_rejects_password_too_long_for_bcrypt(
    tmp_path: Path,
) -> None:
    from app.domain.user.repositories.file_user_repository import FileUserRepository
    from app.domain.user.services.user_service import UserService
    from app.infrastructure.config import FileBackendConfig

    hashing = PasswordHashingConfig(algorithm="bcrypt", bcrypt_cost=10)
    users = tmp_path / "users.yml"
    users.write_text(
        f'users:\n  john:\n    password: "{hash_password("password", hashing)}"\n'
    )
    backend = FileUserRepository(FileBackendConfig(path=users, password=hashing))
    service = UserService(backend, PasswordPolicyService(PasswordPolicyConfig()))

    with pytest.raises(PasswordPolicyError) as exc:
        await service.reset_password("john", "x" * 73)
    assert "too long" in str(exc.value)
    assert await backend.check_password("john", "password")

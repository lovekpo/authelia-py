"""Storage encryption key: startup check, report and rotation."""

from __future__ import annotations

import pytest
from sqlalchemy import LargeBinary
from sqlalchemy.ext.asyncio import AsyncSession

import app.infrastructure.orm_registry  # noqa: F401  (all models registered)
from app.domain.encryption.repositories.encryption_repository import (
    ENCRYPTED_COLUMNS,
    EncryptionRepository,
    column_name,
)
from app.domain.encryption.services.encryption_service import (
    EncryptionKeyMismatchError,
    EncryptionService,
    InvalidEncryptionKeyError,
)
from app.domain.totp.repositories.totp_repository import TOTPRepository, secret_aad
from app.domain.totp.schemas.totp import TOTPConfigurationSchema
from app.infrastructure.crypto import (
    DecryptionError,
    column_aad,
    decrypt_with,
    encrypt_with,
)
from app.infrastructure.database import Base

OLD = "old-storage-key-0123456789"
NEW = "new-storage-key-9876543210"


def _legacy_encrypt(key: str, plaintext: bytes) -> bytes:
    """The pre-HKDF format, rebuilt independently: SHA-256(key), nonce || ct, no AAD."""
    import hashlib
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    aes = AESGCM(hashlib.sha256(key.encode()).digest())
    return nonce + aes.encrypt(nonce, plaintext, None)


async def _add_totp(
    session: AsyncSession, username: str, key: str, *, legacy: bool = False
) -> None:
    plaintext = f"SECRET{username.upper()}".encode()
    secret = (
        _legacy_encrypt(key, plaintext)
        if legacy
        else encrypt_with(key, plaintext, aad=secret_aad(username))
    )
    await TOTPRepository(session).save(
        TOTPConfigurationSchema(
            username=username,
            issuer="example.com",
            algorithm="SHA1",
            digits=6,
            period=30,
            secret=secret,
        )
    )


def _service(session: AsyncSession) -> EncryptionService:
    return EncryptionService(EncryptionRepository(session))


def test_registry_covers_every_binary_column() -> None:
    """New encrypted columns must be registered, or a key change would skip them."""
    not_encrypted = {"encryption_checks.value", "webauthn_credentials.public_key"}
    binary = {
        f"{table.name}.{column.name}"
        for table in Base.metadata.sorted_tables
        for column in table.columns
        if isinstance(column.type, LargeBinary)
    }
    registered = {column_name(model, attr) for model, attr, _ in ENCRYPTED_COLUMNS}
    assert binary - not_encrypted == registered


async def test_first_start_records_check(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    service = _service(db_session)
    await service.ensure_key(OLD)
    report = await service.check(OLD)
    assert report.key_matches_check is True
    assert report.valid
    # Same key again: fine. Another key: refused.
    await service.ensure_key(OLD)
    with pytest.raises(EncryptionKeyMismatchError, match="does not match"):
        await service.ensure_key(NEW)


async def test_first_start_with_wrong_key_is_refused(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    with pytest.raises(EncryptionKeyMismatchError, match="totp_configurations"):
        await _service(db_session).ensure_key(NEW)
    # Nothing recorded, so the right key still works afterwards.
    await _service(db_session).ensure_key(OLD)


async def test_check_reports_undecryptable_rows(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", NEW)
    report = await _service(db_session).check(OLD)
    assert report.key_matches_check is None
    assert [(c.column, c.total, c.invalid) for c in report.columns] == [
        ("totp_configurations.secret", 2, 1)
    ]
    assert not report.valid


async def test_change_key_reencrypts_everything(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", OLD)
    service = _service(db_session)
    await service.ensure_key(OLD)

    counts = await service.change_key(OLD, NEW)

    assert counts == {"totp_configurations.secret": 2}
    stored = await TOTPRepository(db_session).get("john")
    assert stored is not None
    assert decrypt_with(NEW, stored.secret, aad=secret_aad("john")) == b"SECRETJOHN"
    with pytest.raises(DecryptionError):
        decrypt_with(OLD, stored.secret, aad=secret_aad("john"))
    await service.ensure_key(NEW)
    with pytest.raises(EncryptionKeyMismatchError):
        await service.ensure_key(OLD)


async def test_change_key_refuses_bad_input(db_session: AsyncSession) -> None:
    service = _service(db_session)
    with pytest.raises(InvalidEncryptionKeyError, match="at least"):
        await service.change_key(OLD, "short")
    with pytest.raises(InvalidEncryptionKeyError, match="equals"):
        await service.change_key(OLD, OLD)


async def test_change_key_is_all_or_nothing(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", "some-third-key-000000000")
    with pytest.raises(EncryptionKeyMismatchError, match="refusing"):
        await _service(db_session).change_key(OLD, NEW)
    john = await TOTPRepository(db_session).get("john")
    assert john is not None
    assert decrypt_with(OLD, john.secret, aad=secret_aad("john")) == b"SECRETJOHN"


async def test_rewrite_rolls_back_on_failure(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", OLD)
    calls = 0

    def flaky(value: bytes, aad: bytes) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("boom")
        return encrypt_with(NEW, decrypt_with(OLD, value, aad=aad), aad=aad)

    from app.infrastructure.clock import utcnow

    with pytest.raises(RuntimeError):
        await EncryptionRepository(db_session).rewrite_all(
            flaky, "check", b"x", utcnow()
        )
    for user in ("john", "harry"):
        row = await TOTPRepository(db_session).get(user)
        assert row is not None
        assert decrypt_with(OLD, row.secret, aad=secret_aad(user)).startswith(b"SECRET")
    assert await EncryptionRepository(db_session).get_check("check") is None


# ---- format: HKDF key, AAD binding, legacy upgrade ----------------------------------


def test_ciphertext_is_bound_to_its_context() -> None:
    aad = column_aad("t.c", "john")
    value = encrypt_with(OLD, b"secret", aad=aad)
    assert value[0] == 1  # format version
    assert decrypt_with(OLD, value, aad=aad) == b"secret"
    for other in (column_aad("t.c", "harry"), column_aad("t.other", "john"), b""):
        with pytest.raises(DecryptionError):
            decrypt_with(OLD, value, aad=other)
    with pytest.raises(DecryptionError):
        decrypt_with(NEW, value, aad=aad)


def test_key_is_not_a_bare_sha256_of_the_secret() -> None:
    import hashlib

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    value = encrypt_with(OLD, b"secret", aad=b"")
    nonce, body = value[1:13], value[13:]
    with pytest.raises(Exception):  # noqa: B017 - InvalidTag
        AESGCM(hashlib.sha256(OLD.encode()).digest()).decrypt(nonce, body, b"")


def test_legacy_values_only_decrypt_when_allowed() -> None:
    legacy = _legacy_encrypt(OLD, b"secret")
    aad = column_aad("t.c", "john")
    with pytest.raises(DecryptionError):
        decrypt_with(OLD, legacy, aad=aad)
    assert decrypt_with(OLD, legacy, aad=aad, allow_legacy=True) == b"secret"
    with pytest.raises(DecryptionError):
        decrypt_with(NEW, legacy, aad=aad, allow_legacy=True)


async def test_swapped_totp_secret_is_rejected(db_session: AsyncSession) -> None:
    """A database writer cannot move their own (known) TOTP secret onto a victim."""
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", OLD)
    repo = TOTPRepository(db_session)
    harry = await repo.get("harry")
    john = await repo.get("john")
    assert harry is not None and john is not None
    await repo.save(john.model_copy(update={"secret": harry.secret}))

    report = await _service(db_session).check(OLD)
    assert [(c.column, c.invalid) for c in report.columns] == [
        ("totp_configurations.secret", 1)
    ]


async def test_startup_upgrades_legacy_data(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD, legacy=True)
    await _add_totp(db_session, "harry", OLD)
    repo = EncryptionRepository(db_session)
    from app.domain.encryption.services.encryption_service import (
        CHECK_NAME,
        CHECK_PLAINTEXT,
    )
    from app.infrastructure.clock import utcnow

    await repo.save_check(CHECK_NAME, _legacy_encrypt(OLD, CHECK_PLAINTEXT), utcnow())
    service = _service(db_session)

    report = await service.check(OLD)
    assert report.valid
    assert [(c.column, c.legacy) for c in report.columns] == [
        ("totp_configurations.secret", 1)
    ]
    with pytest.raises(EncryptionKeyMismatchError):
        await service.ensure_key(NEW)

    await service.ensure_key(OLD)

    john = await TOTPRepository(db_session).get("john")
    assert john is not None
    assert decrypt_with(OLD, john.secret, aad=secret_aad("john")) == b"SECRETJOHN"
    report = await service.check(OLD)
    assert report.key_matches_check is True
    assert [c.legacy for c in report.columns] == [0]
    await service.ensure_key(OLD)  # idempotent


async def test_first_start_upgrades_legacy_data(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD, legacy=True)
    service = _service(db_session)
    await service.ensure_key(OLD)
    john = await TOTPRepository(db_session).get("john")
    assert john is not None
    assert decrypt_with(OLD, john.secret, aad=secret_aad("john")) == b"SECRETJOHN"
    assert (await service.check(OLD)).key_matches_check is True


async def test_change_key_upgrades_legacy_values(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD, legacy=True)
    await _service(db_session).change_key(OLD, NEW)
    john = await TOTPRepository(db_session).get("john")
    assert john is not None
    assert decrypt_with(NEW, john.secret, aad=secret_aad("john")) == b"SECRETJOHN"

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
from app.domain.totp.repositories.totp_repository import TOTPRepository
from app.domain.totp.schemas.totp import TOTPConfigurationSchema
from app.infrastructure.crypto import (
    DecryptionError,
    decrypt_with,
    encrypt_with,
)
from app.infrastructure.database import Base

OLD = "old-storage-key-0123456789"
NEW = "new-storage-key-9876543210"


async def _add_totp(session: AsyncSession, username: str, key: str) -> None:
    await TOTPRepository(session).save(
        TOTPConfigurationSchema(
            username=username,
            issuer="example.com",
            algorithm="SHA1",
            digits=6,
            period=30,
            secret=encrypt_with(key, f"SECRET{username.upper()}".encode()),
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
    registered = {column_name(model, attr) for model, attr in ENCRYPTED_COLUMNS}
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
    assert decrypt_with(NEW, stored.secret) == b"SECRETJOHN"
    with pytest.raises(DecryptionError):
        decrypt_with(OLD, stored.secret)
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
    assert decrypt_with(OLD, john.secret) == b"SECRETJOHN"  # untouched


async def test_rewrite_rolls_back_on_failure(db_session: AsyncSession) -> None:
    await _add_totp(db_session, "john", OLD)
    await _add_totp(db_session, "harry", OLD)
    calls = 0

    def flaky(value: bytes) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("boom")
        return encrypt_with(NEW, decrypt_with(OLD, value))

    from app.infrastructure.clock import utcnow

    with pytest.raises(RuntimeError):
        await EncryptionRepository(db_session).rewrite_all(
            flaky, "check", b"x", utcnow()
        )
    for user in ("john", "harry"):
        row = await TOTPRepository(db_session).get(user)
        assert row is not None
        assert decrypt_with(OLD, row.secret).startswith(b"SECRET")
    assert await EncryptionRepository(db_session).get_check("check") is None

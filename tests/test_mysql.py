"""Checks that only mean something on a real MySQL (skipped without ``MYSQL_TEST_URL``).

The rest of the suite also runs on MySQL in that mode; these cover what SQLite cannot:
the migrations themselves, server time zone, binary/utf8mb4 round trips.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.domain.duo.repositories.duo_device_repository import DuoDeviceRepository
from app.domain.duo.repositories.models.duo_device import DuoDevice
from app.domain.encryption.repositories.models.encryption_check import (
    EncryptionCheck,
)
from app.domain.preference.repositories.models.user_preference import UserPreference
from app.domain.preference.repositories.preference_repository import (
    PreferenceRepository,
)
from app.domain.regulation.repositories.models.authentication_log import (
    AuthenticationLog,
)
from app.domain.totp.repositories.models.totp import TOTPConfiguration
from app.domain.webauthn.repositories.models.webauthn import WebAuthnCredential
from app.infrastructure.clock import utcnow
from app.infrastructure.database import Base
from tests.mysql_support import MYSQL_TEST_URL, alembic_config, reset_schema

pytestmark = pytest.mark.skipif(
    not MYSQL_TEST_URL, reason="MYSQL_TEST_URL is not set (MySQL integration run)"
)


def _diff(connection: Connection) -> list:
    context = MigrationContext.configure(connection, opts={"compare_type": True})
    return compare_metadata(context, Base.metadata)


async def test_migrated_schema_matches_models(db_session: AsyncSession) -> None:
    """`alembic check` on MySQL: models changed without a migration fail here."""
    connection = await db_session.connection()
    assert await connection.run_sync(_diff) == []


def test_every_migration_downgrades_and_upgrades() -> None:
    """Stairway: each revision can be applied, rolled back and re-applied."""
    config = alembic_config()
    revisions = list(
        ScriptDirectory.from_config(config).walk_revisions("base", "heads")
    )
    try:
        command.downgrade(config, "base")
        for revision in reversed(revisions):
            command.upgrade(config, revision.revision)
            command.downgrade(config, revision.down_revision or "base")
            command.upgrade(config, revision.revision)
    finally:
        reset_schema()


async def test_server_time_zone_does_not_leak(db_session: AsyncSession) -> None:
    """Timestamps are naive UTC whatever MySQL's time zone (compose runs it at +09:00)."""
    server_offset = (
        await db_session.execute(text("SELECT TIMEDIFF(NOW(), UTC_TIMESTAMP())"))
    ).scalar_one()
    now = utcnow()
    db_session.add_all(
        [
            TOTPConfiguration(
                username="john",
                issuer="authelia",
                algorithm="SHA1",
                digits=6,
                period=30,
                secret=b"x",
            ),
            WebAuthnCredential(
                username="john",
                rp_id="example.com",
                description="key",
                credential_id="cred",
                public_key=b"k",
            ),
        ]
    )
    await db_session.commit()
    await PreferenceRepository(db_session).set_method("john", "totp")
    await PreferenceRepository(db_session).set_method("john", "webauthn")  # update
    await DuoDeviceRepository(db_session).save("john", "DEVICE", "push")
    await DuoDeviceRepository(db_session).save("john", "DEVICE2", "push")  # update

    db_session.expire_all()
    stamps = {
        "totp.created_at": select(TOTPConfiguration.created_at),
        "webauthn.created_at": select(WebAuthnCredential.created_at),
        "preference.updated_at": select(UserPreference.updated_at),
        "duo.updated_at": select(DuoDevice.updated_at),
    }
    for name, stmt in stamps.items():
        value = (await db_session.execute(stmt)).scalar_one()
        assert abs(value - now) < timedelta(minutes=1), (name, value, server_offset)


async def test_binary_and_utf8mb4_round_trip(db_session: AsyncSession) -> None:
    every_byte = bytes(range(256))
    db_session.add(EncryptionCheck(name="bytes", value=every_byte, updated_at=utcnow()))
    uri = "https://example.com/경로/😀?q=' OR 1=1 --"
    db_session.add(
        AuthenticationLog(
            time=utcnow(),
            successful=False,
            username="조😀",
            auth_type="password",
            request_uri=uri,
        )
    )
    await db_session.commit()
    db_session.expire_all()
    stored = await db_session.get(EncryptionCheck, "bytes")
    assert stored is not None and stored.value == every_byte
    log = (await db_session.execute(select(AuthenticationLog))).scalar_one()
    assert (log.username, log.request_uri) == ("조😀", uri)


async def test_connection_uses_utf8mb4() -> None:
    engine = create_async_engine(MYSQL_TEST_URL)
    try:
        async with engine.connect() as conn:
            charset = (
                await conn.execute(text("SELECT @@character_set_connection"))
            ).scalar_one()
    finally:
        await engine.dispose()
    assert charset == "utf8mb4"

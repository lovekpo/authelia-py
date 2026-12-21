"""Administrator tooling: policy explanation, bans, second factor management (+ CLI)."""

from __future__ import annotations

import asyncio
import itertools
import stat
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from typer.testing import CliRunner

import app.infrastructure.database as database
from app.domain.authorization.schemas.authorization import (
    AccessTargetSchema,
    SubjectSchema,
)
from app.domain.authorization.services.authorizer import Authorizer
from app.domain.regulation.repositories.authentication_log_repository import (
    AuthenticationLogRepository,
)
from app.domain.regulation.repositories.ban_repository import BanRepository
from app.domain.regulation.services.regulation_service import (
    PERMANENT,
    InvalidBanError,
    RegulationService,
)
from app.domain.totp.repositories.totp_repository import TOTPRepository, secret_aad
from app.domain.totp.schemas.totp import TOTPConfigurationSchema
from app.domain.totp.services.totp_admin_service import (
    TOTPAdminService,
    TOTPExportError,
)
from app.domain.webauthn.repositories.webauthn_repository import WebAuthnRepository
from app.domain.webauthn.schemas.webauthn import NewWebAuthnCredentialSchema
from app.domain.webauthn.services.webauthn_admin_service import WebAuthnAdminService
from app.entrypoints.cli.main import app as cli
from app.infrastructure.config import Policy, RegulationConfig, settings
from app.infrastructure.crypto import encrypt, encrypt_with
from app.infrastructure.database import Base
from tests.conftest import TEST_DB_URL
from tests.mysql_support import MYSQL_TEST_URL, clear_tables

runner = CliRunner()

# ---- access-control check-policy ----------------------------------------------------


def _target(domain: str, path: str = "/", method: str = "GET", ip: str | None = None):
    return AccessTargetSchema(
        scheme="https", domain=domain, path=path, method=method, remote_ip=ip
    )


def test_explain_agrees_with_policy_for() -> None:
    """The diagnostic walk must never disagree with the forward-auth decision."""
    authorizer = Authorizer(settings.access_control)
    domains = [
        "public.example.com",
        "secure.example.com",
        "admin.example.com",
        "a.internal.example.com",
        "john.home.example.com",
        "dev.example.com",
        "api.example.com",
        "unknown.example.org",
    ]
    subjects = [
        SubjectSchema(),
        SubjectSchema(username="john", groups=["admins", "dev"]),
        SubjectSchema(username="bob", groups=["dev"]),
        SubjectSchema(client_id="bearer-machine"),
    ]
    for domain, path, method, ip, subject in itertools.product(
        domains, ["/", "/api/x"], ["GET", "POST"], [None, "10.1.2.3"], subjects
    ):
        target = _target(domain, path, method, ip)
        explanation = authorizer.explain(target, subject)
        assert explanation.policy == authorizer.policy_for(target, subject), (
            target,
            subject,
        )
        assert len(explanation.rules) == len(settings.access_control.rules)


def test_explain_reports_criteria() -> None:
    authorizer = Authorizer(settings.access_control)
    dev = authorizer.explain(_target("dev.example.com", "/web", "GET"), SubjectSchema())
    rule = next(r for r in dev.rules if r.resources is not None)
    assert (rule.domain, rule.resources, rule.methods, rule.result) == (
        True,
        False,
        True,
        "no_match",
    )

    admin = authorizer.explain(_target("admin.example.com"), SubjectSchema())
    decisive = admin.rules[admin.decisive_rule or 0]
    assert (decisive.subject, admin.policy) == ("requires_login", Policy.ONE_FACTOR)

    nobody = authorizer.explain(_target("unknown.example.org"), SubjectSchema())
    assert nobody.decisive_rule is None
    assert nobody.policy == settings.access_control.default_policy


def test_check_policy_cli() -> None:
    result = runner.invoke(
        cli,
        [
            "access-control",
            "check-policy",
            "--url",
            "https://admin.example.com/",
            "--username",
            "john",
            "--groups",
            "admins",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "subject: user john (groups: admins)" in result.output
    assert "policy: two_factor (rule #" in result.output

    anonymous = runner.invoke(
        cli, ["access-control", "check-policy", "--url", "https://admin.example.com/"]
    )
    assert "depends on the user" in anonymous.output

    verbose = runner.invoke(
        cli,
        [
            "access-control",
            "check-policy",
            "--url",
            "https://nowhere.example.org/",
            "--verbose",
        ],
    )
    assert "policy: deny (default_policy)" in verbose.output
    assert "domain=public.example.com" in verbose.output

    bad = runner.invoke(cli, ["access-control", "check-policy", "--url", "nope"])
    assert bad.exit_code == 2


# ---- bans ---------------------------------------------------------------------------


def _regulation(
    session: AsyncSession, config: RegulationConfig | None = None
) -> RegulationService:
    return RegulationService(
        AuthenticationLogRepository(session),
        config or settings.regulation,
        BanRepository(session),
    )


async def _fail(client: AsyncClient, username: str, times: int = 3) -> None:
    for _ in range(times):
        resp = await client.post(
            "/api/v1/firstfactor", json={"username": username, "password": "bad"}
        )
        assert resp.status_code == 401


async def _login_status(client: AsyncClient, username: str, ip: str = "") -> int:
    headers = {"X-Forwarded-For": ip} if ip else {}
    resp = await client.post(
        "/api/v1/firstfactor",
        json={"username": username, "password": "password"},
        headers=headers,
    )
    return resp.status_code


async def test_revoke_lifts_an_automatic_ban(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await _fail(client, "harry")
    assert await _login_status(client, "harry") == 401
    service = _regulation(db_session)
    [ban] = await service.list_bans()
    assert (ban.kind, ban.subject, ban.source) == ("user", "harry", "regulation")
    assert ban.until is not None

    assert await service.revoke_ban("user", "harry") is True
    assert await service.list_bans() == []
    assert await _login_status(client, "harry") == 200
    # Later failures count from zero again.
    await _fail(client, "harry", times=2)
    assert await _login_status(client, "harry") == 200
    assert await service.revoke_ban("user", "nobody") is False


async def test_manual_ban_applies_even_without_regulation(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings.regulation, "max_retries", 0)
    service = _regulation(db_session)
    ban = await service.add_ban("user", "harry", reason="left the company")
    assert ban.expires_at is None
    assert await service.banned_until("harry") == PERMANENT
    assert await _login_status(client, "harry") == 401

    [listed] = await service.list_bans()
    assert (listed.source, listed.until, listed.reason) == (
        "manual",
        None,
        "left the company",
    )
    assert await service.revoke_ban("user", "harry") is True
    assert await _login_status(client, "harry") == 200


async def test_manual_ip_ban(client: AsyncClient, db_session: AsyncSession) -> None:
    service = _regulation(db_session)
    ban = await service.add_ban("ip", " 2001:DB8::1 ", timedelta(hours=1))
    assert ban.subject == "2001:db8::1"  # normalised
    assert ban.expires_at is not None
    # IP bans apply whatever `regulation.modes` says (here: user only).
    assert await _login_status(client, "harry", "2001:db8::1") == 401
    assert await _login_status(client, "harry", "203.0.113.9") == 200


async def test_expired_manual_ban(db_session: AsyncSession) -> None:
    repo = BanRepository(db_session)
    from app.infrastructure.clock import utcnow

    now = utcnow()
    # DATETIME keeps whole seconds: expire it clearly in the past.
    await repo.add_manual_ban(
        "user", "harry", "", now - timedelta(hours=2), now - timedelta(minutes=1)
    )
    assert await _regulation(db_session).banned_until("harry") is None


async def test_ban_input_validation(db_session: AsyncSession) -> None:
    service = _regulation(db_session)
    with pytest.raises(InvalidBanError):
        await service.add_ban("ip", "not-an-ip")
    with pytest.raises(InvalidBanError):
        await service.add_ban("user", "  ")
    with pytest.raises(InvalidBanError):
        await service.add_ban("user", "harry", timedelta(0))


# ---- second factor administration ---------------------------------------------------


async def _save_totp(session: AsyncSession, username: str, secret: bytes) -> None:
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


async def test_totp_admin(db_session: AsyncSession) -> None:
    service = TOTPAdminService(TOTPRepository(db_session))
    await _save_totp(
        db_session,
        "john",
        encrypt(b"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", aad=secret_aad("john")),
    )
    [exported] = await service.export()
    assert exported.secret == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    assert exported.uri.startswith(
        "otpauth://totp/example.com:john?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    )
    assert [c.username for c in await service.list()] == ["john"]

    await _save_totp(
        db_session,
        "harry",
        encrypt_with("another-key-0123456789", b"X", aad=secret_aad("harry")),
    )
    with pytest.raises(TOTPExportError, match="harry"):
        await service.export()

    assert await service.delete("john") is True
    assert await service.delete("john") is False


def _credential(username: str, description: str) -> NewWebAuthnCredentialSchema:
    return NewWebAuthnCredentialSchema(
        username=username,
        rp_id="example.com",
        description=description,
        credential_id=f"{username}-{description}",
        public_key=b"\x01\x02",
        sign_count=0,
        aaguid="",
        attestation_type="none",
        transports=["usb"],
        backup_eligible=False,
        backup_state=False,
        discoverable=False,
    )


async def test_webauthn_admin(db_session: AsyncSession) -> None:
    repo = WebAuthnRepository(db_session)
    for username, description in [
        ("john", "a"),
        ("john", "b"),
        ("john", "c"),
        ("bob", "a"),
    ]:
        await repo.create(_credential(username, description))
    service = WebAuthnAdminService(repo)
    assert len(await service.list()) == 4
    by_name = await service.delete("john", description="b")
    assert [c.description for c in by_name] == ["b"]
    first = (await service.list("john"))[0]
    assert [c.id for c in await service.delete("john", id_=first.id)] == [first.id]
    assert await service.delete("john", id_=first.id) == []
    assert [c.description for c in await service.delete("john")] == ["c"]
    assert [c.username for c in await service.list()] == ["bob"]


# ---- CLI against a database ---------------------------------------------------------


@pytest.fixture
def cli_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, database_schema: None
) -> Iterator[async_sessionmaker[AsyncSession]]:
    """Point the CLI's engine at a test database (CLI commands run their own loop)."""
    url = TEST_DB_URL if MYSQL_TEST_URL else f"sqlite+aiosqlite:///{tmp_path}/cli.db"
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def _prepare() -> None:
        if MYSQL_TEST_URL:
            await clear_tables(engine)
        else:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(_prepare())
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "AsyncSessionFactory", factory)
    yield factory
    asyncio.run(engine.dispose())


def _seed(factory: async_sessionmaker[AsyncSession], action) -> None:  # type: ignore[no-untyped-def]
    async def _run() -> None:
        async with factory() as session:
            await action(session)
        await database.engine.dispose()

    asyncio.run(_run())


def test_bans_cli(cli_db: async_sessionmaker[AsyncSession]) -> None:
    assert runner.invoke(cli, ["storage", "bans", "list"]).output.strip() == (
        "no active bans"
    )
    added = runner.invoke(
        cli, ["storage", "bans", "add", "ip", "192.0.2.7", "--duration", "1d"]
    )
    assert added.exit_code == 0, added.output
    assert "banned ip 192.0.2.7 until" in added.output
    runner.invoke(cli, ["storage", "bans", "add", "user", "harry", "--reason", "abuse"])

    listed = runner.invoke(cli, ["storage", "bans", "list"]).output
    assert "192.0.2.7" in listed and "harry" in listed and "abuse" in listed
    only_users = runner.invoke(cli, ["storage", "bans", "list", "--kind", "user"])
    assert "192.0.2.7" not in only_users.output

    revoked = runner.invoke(cli, ["storage", "bans", "revoke", "user", "harry"])
    assert "can sign in again" in revoked.output
    again = runner.invoke(cli, ["storage", "bans", "revoke", "user", "harry"])
    assert "was not banned" in again.output

    bad = runner.invoke(cli, ["storage", "bans", "add", "ip", "nope"])
    assert bad.exit_code == 1
    bad_duration = runner.invoke(
        cli, ["storage", "bans", "add", "user", "x", "--duration", "soon"]
    )
    assert bad_duration.exit_code == 1


def test_totp_cli(cli_db: async_sessionmaker[AsyncSession], tmp_path: Path) -> None:
    _seed(
        cli_db,
        lambda s: _save_totp(
            s,
            "john",
            encrypt(b"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", aad=secret_aad("john")),
        ),
    )
    assert "john" in runner.invoke(cli, ["storage", "user", "totp", "list"]).output

    output = tmp_path / "totp.yml"
    exported = runner.invoke(
        cli, ["storage", "user", "totp", "export", "--output", str(output)]
    )
    assert exported.exit_code == 0, exported.output
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    data = yaml.safe_load(output.read_text())
    assert (
        data["totp_configurations"][0]["secret"] == "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    )
    overwrite = runner.invoke(
        cli, ["storage", "user", "totp", "export", "--output", str(output)]
    )
    assert overwrite.exit_code == 1 and "already exists" in overwrite.output

    declined = runner.invoke(
        cli, ["storage", "user", "totp", "delete", "john"], input="n\n"
    )
    assert declined.exit_code == 1
    deleted = runner.invoke(cli, ["storage", "user", "totp", "delete", "john", "-y"])
    assert deleted.exit_code == 0, deleted.output
    missing = runner.invoke(cli, ["storage", "user", "totp", "delete", "john", "-y"])
    assert missing.exit_code == 1


def test_webauthn_cli(cli_db: async_sessionmaker[AsyncSession], tmp_path: Path) -> None:
    async def _seed_keys(session: AsyncSession) -> None:
        repo = WebAuthnRepository(session)
        await repo.create(_credential("john", "yubikey"))
        await repo.create(_credential("john", "phone"))

    _seed(cli_db, _seed_keys)
    listed = runner.invoke(cli, ["storage", "user", "webauthn", "list"]).output
    assert "yubikey" in listed and "phone" in listed

    output = tmp_path / "webauthn.yml"
    runner.invoke(
        cli, ["storage", "user", "webauthn", "export", "--output", str(output)]
    )
    exported = yaml.safe_load(output.read_text())["webauthn_credentials"]
    assert {c["public_key"] for c in exported} == {"AQI"}

    no_target = runner.invoke(cli, ["storage", "user", "webauthn", "delete", "john"])
    assert no_target.exit_code == 2
    both = runner.invoke(
        cli, ["storage", "user", "webauthn", "delete", "john", "--id", "1", "--all"]
    )
    assert both.exit_code == 2
    one = runner.invoke(
        cli,
        [
            "storage",
            "user",
            "webauthn",
            "delete",
            "john",
            "--description",
            "phone",
            "-y",
        ],
    )
    assert one.exit_code == 0 and "(phone)" in one.output
    rest = runner.invoke(
        cli, ["storage", "user", "webauthn", "delete", "john", "--all", "-y"]
    )
    assert "(yubikey)" in rest.output
    none = runner.invoke(
        cli, ["storage", "user", "webauthn", "delete", "john", "--all", "-y"]
    )
    assert none.exit_code == 1

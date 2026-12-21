"""``authelia-py`` command line interface."""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
import string
import sys
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

app = typer.Typer(
    no_args_is_help=True, help="authelia-py: SSO portal and OIDC provider."
)
crypto_app = typer.Typer(no_args_is_help=True, help="Cryptographic helpers.")
storage_app = typer.Typer(no_args_is_help=True, help="Storage (database) management.")
app.add_typer(crypto_app, name="crypto")
app.add_typer(storage_app, name="storage")
encryption_app = typer.Typer(
    no_args_is_help=True, help="Storage encryption key (TOTP secrets at rest)."
)
storage_app.add_typer(encryption_app, name="encryption")
access_control_app = typer.Typer(no_args_is_help=True, help="Access control rules.")
app.add_typer(access_control_app, name="access-control")
bans_app = typer.Typer(
    no_args_is_help=True, help="Login bans (automatic regulation and manual)."
)
storage_app.add_typer(bans_app, name="bans")
user_app = typer.Typer(no_args_is_help=True, help="Per-user second factor data.")
storage_app.add_typer(user_app, name="user")
totp_app = typer.Typer(no_args_is_help=True, help="TOTP configurations.")
user_app.add_typer(totp_app, name="totp")
webauthn_app = typer.Typer(no_args_is_help=True, help="WebAuthn credentials.")
user_app.add_typer(webauthn_app, name="webauthn")

ROOT = Path(__file__).resolve().parents[3]


@app.command()
def serve(
    host: Annotated[str | None, typer.Option(help="Bind address")] = None,
    port: Annotated[int | None, typer.Option(help="Bind port")] = None,
    reload: Annotated[bool, typer.Option(help="Auto-reload on code changes")] = False,
) -> None:
    """Run the server (uvicorn). Production images use gunicorn + uvicorn workers."""
    import uvicorn

    from app.infrastructure.config import settings

    uvicorn.run(
        "app.main:app",
        host=host or settings.server.host,
        port=port or settings.server.port,
        reload=reload,
        proxy_headers=False,  # X-Forwarded-* are evaluated against trusted_proxies
    )


@app.command("validate-config")
def validate_config() -> None:
    """Load and validate the configuration (file + environment)."""
    from pydantic import ValidationError

    try:
        from app.infrastructure.config import Settings, config_file_path

        loaded = Settings()
    except ValidationError as exc:
        typer.secho(f"Configuration is invalid:\n{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    typer.secho(f"Configuration OK ({config_file_path()})", fg=typer.colors.GREEN)
    typer.echo(f"  backend: {'ldap' if loaded.authentication_backend.ldap else 'file'}")
    typer.echo(
        f"  2FA methods: {', '.join(loaded.available_second_factor_methods) or '-'}"
    )
    typer.echo(
        f"  cookie domains: {', '.join(c.domain for c in loaded.session.cookies) or '-'}"
    )
    typer.echo(f"  access rules: {len(loaded.access_control.rules)}")
    oidc = loaded.identity_providers.oidc
    typer.echo(f"  OIDC clients: {len(oidc.clients) if oidc else 0}")
    if oidc and oidc.issuer_private_keys:
        from app.domain.oidc.services.keys import KeyManager

        try:
            keys = KeyManager.from_config(oidc, allow_ephemeral=False)
        except ValueError as exc:  # unparsable PEM, public key, duplicate kid …
            typer.secho(f"OIDC keys are invalid: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(1) from exc
        signer = keys.signing_key("RS256")[1].kid  # ID tokens are signed RS256
        for key in keys.keys:
            if key.kid == signer:
                role = "signs ID tokens"
            elif key.signing and key.algorithm == "RS256":
                role = "unused (an earlier RS256 key signs)"
            else:
                role = "published only"
            typer.echo(f"  OIDC key {key.kid} ({key.algorithm}): {role}")


@crypto_app.command("hash")
def crypto_hash(
    password: Annotated[
        str | None, typer.Option(help="Password (prompted when omitted)")
    ] = None,
    algorithm: Annotated[
        str, typer.Option(help="argon2 | bcrypt | pbkdf2 | scrypt | sha2crypt")
    ] = "argon2",
    variant: Annotated[
        str, typer.Option(help="sha2crypt variant: sha256 | sha512")
    ] = "sha512",
) -> None:
    """Hash a password for the users database or an OIDC client secret."""
    from app.domain.user.services.password_hashing import (
        PasswordTooLongError,
        hash_password,
    )
    from app.infrastructure.config import PasswordHashingConfig

    if password is None:
        password = typer.prompt("Password", hide_input=True, confirmation_prompt=True)
    config = PasswordHashingConfig(
        algorithm=algorithm,  # type: ignore[arg-type]
        sha2crypt_variant=variant,  # type: ignore[arg-type]
    )
    try:
        typer.echo(hash_password(password, config))
    except PasswordTooLongError as exc:
        typer.echo(
            f"error: {algorithm} accepts at most {exc.max_bytes} bytes", err=True
        )
        raise typer.Exit(1) from exc


@crypto_app.command("rand")
def crypto_rand(
    length: Annotated[int, typer.Option(min=8, max=1024)] = 64,
    charset: Annotated[str, typer.Option(help="alphanumeric | hex")] = "alphanumeric",
) -> None:
    """Random string for secrets (STORAGE_ENCRYPTION_KEY, OIDC_HMAC_SECRET, client secrets)."""
    alphabet = (
        string.hexdigits[:16]
        if charset == "hex"
        else string.ascii_letters + string.digits
    )
    typer.echo("".join(secrets.choice(alphabet) for _ in range(length)))


@crypto_app.command("rsa")
def crypto_rsa(
    bits: Annotated[int, typer.Option(min=2048, max=8192)] = 4096,
    output: Annotated[Path | None, typer.Option(help="Write the PEM here")] = None,
) -> None:
    """Generate an RSA private key (PEM) for identity_providers.oidc.jwks."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    if output:
        output.write_text(pem)
        output.chmod(0o600)
        typer.echo(f"Wrote {output}")
    else:
        typer.echo(pem)


@storage_app.command("migrate")
def storage_migrate(
    revision: Annotated[str, typer.Argument(help="Target revision")] = "head",
) -> None:
    """Apply database migrations (alembic upgrade)."""
    from alembic import command
    from alembic.config import Config

    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    command.upgrade(config, revision)


@storage_app.command("cleanup")
def storage_cleanup(
    auth_log_retention_days: Annotated[int, typer.Option(min=1)] = 30,
) -> None:
    """Purge expired tokens / codes and old authentication logs."""
    from app.entrypoints.cli.cleanup import run_cleanup
    from app.infrastructure.config import settings
    from app.infrastructure.log import configure_logging

    configure_logging(settings.log)
    try:
        results = asyncio.run(run_cleanup(timedelta(days=auth_log_retention_days)))
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    for name, count in results.items():
        typer.echo(f"{name}: {count} removed")


def _run_with_session[T](action: Callable[[AsyncSession], Awaitable[T]]) -> T:
    """Run ``action`` with one DB session, then dispose of the engine.

    Administrator actions are logged (audit trail) through the ``log`` settings.
    """
    from app.infrastructure.config import settings
    from app.infrastructure.database import AsyncSessionFactory, engine
    from app.infrastructure.log import configure_logging

    configure_logging(settings.log)

    async def _run() -> T:
        try:
            async with AsyncSessionFactory() as session:
                return await action(session)
        finally:
            await engine.dispose()

    return asyncio.run(_run())


def _encryption_service(session: AsyncSession) -> Any:
    from app.domain.encryption.repositories.encryption_repository import (
        EncryptionRepository,
    )
    from app.domain.encryption.services.encryption_service import EncryptionService

    return EncryptionService(EncryptionRepository(session))


def _when(value: datetime | None, empty: str = "-") -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value is not None else empty


def _table(headers: list[str], rows: list[list[str]]) -> None:
    widths = [
        max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
        for i, h in enumerate(headers)
    ]
    for line in [headers, *rows]:
        typer.echo(
            "  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True)).rstrip()
        )


def _write_private(path: Path, content: str) -> None:
    """Create ``path`` readable by the owner only; never overwrite."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        typer.secho(f"refused: {path} already exists", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


@encryption_app.command("check")
def encryption_check(
    verbose: Annotated[bool, typer.Option(help="Show every encrypted column")] = False,
) -> None:
    """Verify that STORAGE_ENCRYPTION_KEY decrypts all stored data."""
    from app.infrastructure.crypto import storage_secret

    report = _run_with_session(
        lambda session: _encryption_service(session).check(storage_secret())
    )
    match report.key_matches_check:
        case True:
            typer.echo("check value: OK")
        case False:
            typer.secho("check value: key does NOT match", fg=typer.colors.RED)
        case None:
            typer.echo("check value: not recorded yet (written at the next start)")
    for column in report.columns:
        if verbose or column.invalid or column.legacy:
            colour = typer.colors.RED if column.invalid else None
            legacy = f", {column.legacy} in the old format" if column.legacy else ""
            typer.secho(
                f"{column.column}: {column.total - column.invalid}/{column.total} "
                f"decryptable{legacy}",
                fg=colour,
            )
    if any(column.legacy for column in report.columns):
        typer.echo("old-format values are upgraded at the next start")
    if not report.valid:
        raise typer.Exit(1)
    typer.secho("storage encryption: OK", fg=typer.colors.GREEN)


@encryption_app.command("change-key")
def encryption_change_key(
    new_encryption_key: Annotated[
        str | None,
        typer.Option(help="New key (prompted when omitted; prefer the prompt)"),
    ] = None,
) -> None:
    """Re-encrypt all stored secrets with a new key (one transaction).

    Stop every authelia-py instance first, then set STORAGE_ENCRYPTION_KEY to the new
    key before starting them again — instances still running with the old key would
    fail to read (and could write) secrets.
    """
    from app.domain.encryption.services.encryption_service import (
        EncryptionKeyMismatchError,
        InvalidEncryptionKeyError,
    )
    from app.infrastructure.crypto import storage_secret

    if new_encryption_key is None:
        new_encryption_key = typer.prompt(
            "New encryption key", hide_input=True, confirmation_prompt=True
        )
    old_key = storage_secret()
    try:
        counts = _run_with_session(
            lambda session: _encryption_service(session).change_key(
                old_key, new_encryption_key
            )
        )
    except (InvalidEncryptionKeyError, EncryptionKeyMismatchError) as exc:
        typer.secho(f"refused: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    for column, count in counts.items():
        typer.echo(f"{column}: {count} re-encrypted")
    typer.secho(
        "Done. Set STORAGE_ENCRYPTION_KEY to the new key before starting authelia-py.",
        fg=typer.colors.GREEN,
    )


# ---- access-control ---------------------------------------------------------------


def _criterion(value: bool | str | None) -> str:
    return {None: "-", True: "yes", False: "no", "match": "yes", "no_match": "no"}.get(
        value, "login"
    )


_RESULT_LABEL = {
    "match": "match",
    "no_match": "-",
    "requires_login": "match after login",
}


@access_control_app.command("check-policy")
def check_policy(
    url: Annotated[str, typer.Option(help="Target URL, e.g. https://app.example.com/")],
    method: Annotated[str, typer.Option(help="HTTP method")] = "GET",
    username: Annotated[str, typer.Option(help="User (omit for anonymous)")] = "",
    groups: Annotated[
        str, typer.Option(help="The user's groups, comma-separated")
    ] = "",
    client_id: Annotated[
        str, typer.Option("--client-id", help="OAuth2 client (Bearer access token)")
    ] = "",
    ip: Annotated[str, typer.Option(help="Client IP (for networks rules)")] = "",
    verbose: Annotated[
        bool, typer.Option(help="Show every rule and its criteria")
    ] = False,
) -> None:
    """Show which access control rule applies to a request, and the resulting policy."""
    from urllib.parse import urlsplit

    from app.domain.authorization.schemas.authorization import (
        AccessTargetSchema,
        SubjectSchema,
    )
    from app.domain.authorization.services.authorizer import Authorizer
    from app.infrastructure.config import settings

    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        typer.secho(f"invalid URL: {url}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    target = AccessTargetSchema(
        scheme=parts.scheme,
        domain=parts.hostname.lower(),
        path=(parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
        method=method.upper(),
        remote_ip=ip or None,
    )
    subject = SubjectSchema(
        username=username,
        groups=[g.strip() for g in groups.split(",") if g.strip()],
        client_id=client_id,
    )
    explanation = Authorizer(settings.access_control).explain(target, subject)

    if subject.client_id:
        who = f"oauth2 client {subject.client_id}"
    elif subject.username:
        who = f"user {subject.username} (groups: {', '.join(subject.groups) or '-'})"
    else:
        who = "anonymous"
    typer.echo(f"request: {target.method} {target.url}  ip={target.remote_ip or '-'}")
    typer.echo(f"subject: {who}")
    typer.echo("")

    decisive = explanation.decisive_rule
    shown = [
        e
        for e in explanation.rules
        if verbose or decisive is None or e.index <= decisive
    ]
    if shown:
        _table(
            [
                "#",
                "policy",
                "domain",
                "resources",
                "methods",
                "networks",
                "subject",
                "",
            ],
            [
                [
                    str(e.index + 1),
                    e.policy.value,
                    _criterion(e.domain),
                    _criterion(e.resources),
                    _criterion(e.methods),
                    _criterion(e.networks),
                    _criterion(e.subject),
                    ("-> " if e.index == decisive else "") + _RESULT_LABEL[e.result],
                ]
                for e in shown
            ],
        )
        typer.echo("")
    if verbose:
        for e in shown:
            rule = settings.access_control.rules[e.index]
            criteria = {
                "domain": rule.domain,
                "domain_regex": rule.domain_regex,
                "resources": rule.resources,
                "methods": rule.methods,
                "networks": rule.networks,
                "subject": [" & ".join(g) for g in rule.subject],
            }
            described = "; ".join(
                f"{k}={', '.join(v)}" for k, v in criteria.items() if v
            )
            typer.echo(f"  #{e.index + 1}: {described}")
        typer.echo("")

    policy = explanation.policy.value
    if decisive is None:
        typer.secho(f"policy: {policy} (default_policy)", bold=True)
    elif explanation.rules[decisive].result == "requires_login":
        typer.secho(
            f"policy: {policy} (rule #{decisive + 1} depends on the user: "
            "sign in first, then it is re-evaluated)",
            bold=True,
        )
    else:
        typer.secho(f"policy: {policy} (rule #{decisive + 1})", bold=True)


# ---- storage bans -------------------------------------------------------------------


class BanKindChoice(StrEnum):
    user = "user"
    ip = "ip"


def _regulation_service(session: AsyncSession) -> Any:
    from app.domain.regulation.repositories.authentication_log_repository import (
        AuthenticationLogRepository,
    )
    from app.domain.regulation.repositories.ban_repository import BanRepository
    from app.domain.regulation.services.regulation_service import RegulationService
    from app.infrastructure.config import settings

    return RegulationService(
        AuthenticationLogRepository(session),
        settings.regulation,
        BanRepository(session),
    )


@bans_app.command("list")
def bans_list(
    kind: Annotated[
        BanKindChoice | None, typer.Option(help="Only user or ip bans")
    ] = None,
) -> None:
    """Active bans: automatic (regulation) and manual."""
    bans = _run_with_session(
        lambda session: _regulation_service(session).list_bans(
            kind.value if kind else None
        )
    )
    if not bans:
        typer.echo("no active bans")
        return
    _table(
        ["kind", "subject", "source", "until", "reason"],
        [
            [b.kind, b.subject, b.source, _when(b.until, "permanent"), b.reason or "-"]
            for b in bans
        ],
    )


@bans_app.command("add")
def bans_add(
    kind: Annotated[BanKindChoice, typer.Argument(help="user or ip")],
    subject: Annotated[str, typer.Argument(help="Username or IP address")],
    duration: Annotated[
        str, typer.Option(help="e.g. 30m, 12h, 7d (omit: until revoked)")
    ] = "",
    reason: Annotated[str, typer.Option(help="Kept with the ban")] = "",
) -> None:
    """Ban a username or an IP address from signing in."""
    from app.domain.regulation.services.regulation_service import InvalidBanError
    from app.infrastructure.config import parse_duration

    try:
        length = parse_duration(duration) if duration else None
        ban = _run_with_session(
            lambda session: _regulation_service(session).add_ban(
                kind.value, subject, length, reason
            )
        )
    except (InvalidBanError, ValueError) as exc:
        typer.secho(f"refused: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    typer.echo(
        f"banned {ban.kind} {ban.subject} until {_when(ban.expires_at, 'revoked')}"
    )


@bans_app.command("revoke")
def bans_revoke(
    kind: Annotated[BanKindChoice, typer.Argument(help="user or ip")],
    subject: Annotated[str, typer.Argument(help="Username or IP address")],
) -> None:
    """Lift every ban on a username or IP (manual, and automatic from past failures)."""
    from app.domain.regulation.services.regulation_service import InvalidBanError

    try:
        was_banned = _run_with_session(
            lambda session: _regulation_service(session).revoke_ban(kind.value, subject)
        )
    except InvalidBanError as exc:
        typer.secho(f"refused: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    if was_banned:
        typer.echo(f"revoked: {kind.value} {subject} can sign in again")
    else:
        typer.echo(f"{kind.value} {subject} was not banned (failures so far reset)")


# ---- storage user totp / webauthn ---------------------------------------------------


def _totp_admin(session: AsyncSession) -> Any:
    from app.domain.totp.repositories.totp_repository import TOTPRepository
    from app.domain.totp.services.totp_admin_service import TOTPAdminService

    return TOTPAdminService(TOTPRepository(session))


def _webauthn_admin(session: AsyncSession) -> Any:
    from app.domain.webauthn.repositories.webauthn_repository import (
        WebAuthnRepository,
    )
    from app.domain.webauthn.services.webauthn_admin_service import (
        WebAuthnAdminService,
    )

    return WebAuthnAdminService(WebAuthnRepository(session))


def _dump_yaml(key: str, items: list[dict[str, Any]]) -> str:
    import yaml

    return yaml.safe_dump({key: items}, sort_keys=False, allow_unicode=True)


@totp_app.command("list")
def totp_list() -> None:
    """Users with a TOTP configuration."""
    configs = _run_with_session(lambda session: _totp_admin(session).list())
    if not configs:
        typer.echo("no TOTP configurations")
        return
    _table(
        ["username", "issuer", "algorithm", "digits", "period", "created", "last used"],
        [
            [
                c.username,
                c.issuer,
                c.algorithm,
                str(c.digits),
                str(c.period),
                _when(c.created_at),
                _when(c.last_used_at),
            ]
            for c in configs
        ],
    )


@totp_app.command("delete")
def totp_delete(
    username: Annotated[str, typer.Argument()],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask")] = False,
) -> None:
    """Delete a user's TOTP configuration (e.g. a lost phone)."""
    if not yes:
        typer.confirm(f"Delete the TOTP configuration of {username}?", abort=True)
    if not _run_with_session(lambda session: _totp_admin(session).delete(username)):
        typer.secho(
            f"{username} has no TOTP configuration", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(1)
    typer.echo(f"deleted the TOTP configuration of {username}")


@totp_app.command("export")
def totp_export(
    output: Annotated[Path, typer.Option(help="YAML file to create (mode 0600)")],
) -> None:
    """Export every TOTP configuration with its secret in PLAINTEXT (backup/migration)."""
    from app.domain.totp.services.totp_admin_service import TOTPExportError

    try:
        exported = _run_with_session(lambda session: _totp_admin(session).export())
    except TOTPExportError as exc:
        typer.secho(f"refused: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    items = [e.model_dump(mode="json") for e in exported]
    _write_private(output, _dump_yaml("totp_configurations", items))
    typer.secho(
        f"exported {len(items)} TOTP configurations to {output} — the file holds "
        "plaintext secrets: store it encrypted and delete it after use",
        fg=typer.colors.YELLOW,
    )


@webauthn_app.command("list")
def webauthn_list(
    username: Annotated[str | None, typer.Option(help="Only this user")] = None,
) -> None:
    """Registered WebAuthn credentials (security keys, passkeys)."""
    credentials = _run_with_session(
        lambda session: _webauthn_admin(session).list(username)
    )
    if not credentials:
        typer.echo("no WebAuthn credentials")
        return
    _table(
        ["id", "username", "description", "rp_id", "passkey", "created", "last used"],
        [
            [
                str(c.id),
                c.username,
                c.description,
                c.rp_id,
                "yes" if c.discoverable else "no",
                _when(c.created_at),
                _when(c.last_used_at),
            ]
            for c in credentials
        ],
    )


@webauthn_app.command("delete")
def webauthn_delete(
    username: Annotated[str, typer.Argument()],
    credential_id: Annotated[
        int | None, typer.Option("--id", help="Credential id (see list)")
    ] = None,
    description: Annotated[str | None, typer.Option(help="Credential name")] = None,
    all_: Annotated[
        bool, typer.Option("--all", help="Every credential of the user")
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask")] = False,
) -> None:
    """Delete one (``--id`` / ``--description``) or all (``--all``) of a user's keys."""
    if (credential_id is None and description is None) == (not all_):
        typer.secho(
            "pass exactly one of --id, --description or --all",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(2)
    if credential_id is not None and description is not None:
        typer.secho(
            "pass --id or --description, not both", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(2)
    what = "every WebAuthn credential" if all_ else "the WebAuthn credential"
    if not yes:
        typer.confirm(f"Delete {what} of {username}?", abort=True)
    deleted = _run_with_session(
        lambda session: _webauthn_admin(session).delete(
            username, id_=credential_id, description=description
        )
    )
    if not deleted:
        typer.secho("no matching credential", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)
    for credential in deleted:
        typer.echo(f"deleted {credential.id} ({credential.description}) of {username}")


@webauthn_app.command("export")
def webauthn_export(
    output: Annotated[Path, typer.Option(help="YAML file to create (mode 0600)")],
) -> None:
    """Export every WebAuthn credential (public keys only — no secrets)."""
    credentials = _run_with_session(lambda session: _webauthn_admin(session).list())
    items = []
    for c in credentials:
        item = c.model_dump(mode="json", exclude={"public_key"})
        item["public_key"] = base64.urlsafe_b64encode(c.public_key).decode().rstrip("=")
        items.append(item)
    _write_private(output, _dump_yaml("webauthn_credentials", items))
    typer.echo(f"exported {len(items)} WebAuthn credentials to {output}")


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

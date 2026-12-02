"""``authelia-py`` command line interface."""

from __future__ import annotations

import asyncio
import secrets
import string
import sys
from datetime import timedelta
from pathlib import Path
from typing import Annotated

import typer

app = typer.Typer(
    no_args_is_help=True, help="authelia-py: SSO portal and OIDC provider."
)
crypto_app = typer.Typer(no_args_is_help=True, help="Cryptographic helpers.")
storage_app = typer.Typer(no_args_is_help=True, help="Storage (database) management.")
app.add_typer(crypto_app, name="crypto")
app.add_typer(storage_app, name="storage")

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
    from app.domain.user.services.password_hashing import hash_password
    from app.infrastructure.config import PasswordHashingConfig

    if password is None:
        password = typer.prompt("Password", hide_input=True, confirmation_prompt=True)
    config = PasswordHashingConfig(
        algorithm=algorithm,  # type: ignore[arg-type]
        sha2crypt_variant=variant,  # type: ignore[arg-type]
    )
    typer.echo(hash_password(password, config))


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
    import logging

    from app.entrypoints.cli.cleanup import run_cleanup

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        results = asyncio.run(run_cleanup(timedelta(days=auth_log_retention_days)))
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(1) from exc
    for name, count in results.items():
        typer.echo(f"{name}: {count} removed")


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

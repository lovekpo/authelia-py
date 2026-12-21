"""Periodic cleanup worker: purges expired identity tokens, old authentication logs and
expired OAuth2 tokens. Run from cron / a scheduled task: ``authelia-py storage cleanup``.
"""

import asyncio
import logging
from datetime import timedelta

from app.infrastructure.clock import utcnow

# Lazy (PEP 810): keep `authelia-py --help` fast and DB drivers out of other commands.
lazy import app.infrastructure.database as database
lazy from app.domain.identity.repositories.identity_repository import IdentityRepository
lazy from app.domain.oidc.repositories.oidc_repository import OIDCRepository
lazy from app.domain.regulation.repositories.authentication_log_repository import (
    AuthenticationLogRepository,
)
lazy from app.domain.totp.repositories.totp_repository import TOTPRepository

logger = logging.getLogger(__name__)


async def run_cleanup(auth_log_retention: timedelta) -> dict[str, int]:
    now = utcnow()
    results: dict[str, int] = {}
    failures: list[tuple[str, Exception]] = []
    try:
        jobs = [
            ("identity", lambda s: IdentityRepository(s).purge_expired(now)),
            (
                "authentication_logs",
                lambda s: AuthenticationLogRepository(s).purge_before(
                    now - auth_log_retention
                ),
            ),
            # Used TOTP steps only matter within the skew window; a day is plenty.
            (
                "totp_history",
                lambda s: TOTPRepository(s).purge_history_before(
                    now - timedelta(days=1)
                ),
            ),
            ("oidc", lambda s: OIDCRepository(s).purge_expired(now)),
        ]
        for name, job in jobs:
            # One session per unit of work; a failing job does not stop the others.
            try:
                async with database.AsyncSessionFactory() as session:
                    results[name] = await job(session)
            except Exception as exc:
                logger.exception("cleanup job %s failed", name)
                failures.append((name, exc))
    finally:
        await database.engine.dispose()
    if failures:
        name, exc = failures[0]
        raise RuntimeError(
            f"{len(failures)} cleanup job(s) failed (e.g. {name}: {exc!r})"
        )
    return results


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    results = asyncio.run(run_cleanup(timedelta(days=30)))
    for name, count in results.items():
        logger.info("cleanup %s: %d rows removed", name, count)

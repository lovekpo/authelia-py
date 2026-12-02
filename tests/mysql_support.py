"""MySQL integration run: ``MYSQL_TEST_URL`` switches the whole suite to a real MySQL.

The schema comes from the Alembic migrations (not ``create_all``) so the migrations
themselves are exercised, and every test starts from empty tables. SQLite cannot catch
driver bugs (bytes escaping), collation, strict-mode, index-length or DDL differences —
this run does.

    docker compose -f docker-compose.test.yml up -d --wait
    MYSQL_TEST_URL=mysql+aiomysql://authelia:authelia@127.0.0.1:3307/authelia_test \\
        uv run pytest
"""

from __future__ import annotations

import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.infrastructure.database import Base

MYSQL_TEST_URL = os.environ.get("MYSQL_TEST_URL", "")
_ROOT = Path(__file__).resolve().parent.parent


def alembic_config() -> Config:
    config = Config(str(_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(_ROOT / "migrations"))
    return config


def reset_schema() -> None:
    """Drop everything and migrate to head (the URL comes from ``MYSQL_URL``)."""
    config = alembic_config()
    command.downgrade(config, "base")
    command.upgrade(config, "head")


async def clear_tables(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        # Children first, so foreign keys stay enforced while deleting.
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(text(f"DELETE FROM `{table.name}`"))

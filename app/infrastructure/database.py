from collections.abc import AsyncGenerator

from sqlalchemy import BigInteger, Integer
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.infrastructure.config import settings


def _engine_options(url: str) -> dict:
    options: dict = {
        "pool_pre_ping": True,
        # Retire pooled connections before MySQL's `wait_timeout` closes them.
        "pool_recycle": 3600,
        "echo": settings.sqlalchemy_echo,
        # Never log bound values (password hashes, token signatures …).
        "hide_parameters": True,
    }
    if not url.startswith("sqlite"):
        options["pool_size"] = settings.db_pool_size
        options["max_overflow"] = settings.db_max_overflow
    return options


engine = create_async_engine(settings.mysql_url, **_engine_options(settings.mysql_url))

AsyncSessionFactory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Declarative base for all ORM models across features."""


async def get_db_session() -> AsyncGenerator[AsyncSession]:
    """FastAPI dependency: one session per request."""
    async with AsyncSessionFactory() as session:
        yield session


# BIGINT primary keys on MySQL; SQLite only auto-increments INTEGER PRIMARY KEY.
BigIntPK = BigInteger().with_variant(Integer(), "sqlite")

from __future__ import annotations

import os
import shutil
from collections.abc import AsyncGenerator, Iterator
from pathlib import Path

# Must be set before the app (and its module-level `settings`) is imported.
_ROOT = Path(__file__).resolve().parent.parent
os.environ["CONFIG_FILE"] = str(_ROOT / "tests" / "config.test.yml")
# MYSQL_TEST_URL runs the suite against a real MySQL (tests/mysql_support.py).
TEST_DB_URL = os.environ.get("MYSQL_TEST_URL") or "sqlite+aiosqlite:///:memory:"
os.environ["MYSQL_URL"] = TEST_DB_URL
os.environ["REDIS_URL"] = "memory://"
os.environ["STORAGE_ENCRYPTION_KEY"] = "test-storage-encryption-key-0123456789"
os.environ["OIDC_HMAC_SECRET"] = "test-oidc-hmac-secret-0123456789abcdef"
os.environ.pop("SSM_PARAMETER_PATH", None)

import fakeredis.aioredis  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient, Request  # noqa: E402
from redis.asyncio import Redis  # noqa: E402
from sqlalchemy.ext.asyncio import (  # noqa: E402
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

import app.domain.authentication.services.first_factor_service as first_factor_module  # noqa: E402
import app.domain.identity.services.password_reset_service as password_reset_module  # noqa: E402
import app.infrastructure.orm_registry  # noqa: E402, F401  (registers all ORM models)
import tests.sqlite_compat  # noqa: E402, F401
from app.infrastructure.config import settings  # noqa: E402
from app.infrastructure.database import Base, get_db_session  # noqa: E402
from app.infrastructure.redis import get_redis, redis_pool  # noqa: E402
from app.main import app  # noqa: E402
from tests.mysql_support import MYSQL_TEST_URL, clear_tables, reset_schema  # noqa: E402

PORTAL = "https://auth.example.com"
NOTIFICATION_FILE = Path(settings.notifier.filesystem.filename)  # type: ignore[union-attr]


@pytest.fixture(autouse=True)
def users_database(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A writable copy of the users database per test (password changes rewrite it)."""
    target = tmp_path / "users.yml"
    shutil.copy(_ROOT / "tests" / "fixtures" / "users.yml", target)
    assert settings.authentication_backend.file is not None
    monkeypatch.setattr(settings.authentication_backend.file, "path", target)
    yield target


@pytest.fixture(autouse=True)
def _no_failure_padding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the anti-timing delay on failed logins to keep the suite fast."""
    monkeypatch.setattr(first_factor_module, "_MIN_FAILURE_SECONDS", 0.0)
    monkeypatch.setattr(first_factor_module, "_JITTER_SECONDS", 0.0)
    monkeypatch.setattr(password_reset_module, "_MIN_START_SECONDS", 0.0)
    monkeypatch.setattr(password_reset_module, "_JITTER_SECONDS", 0.0)
    # Deliver reset emails inline so tests can read them right after the request.
    monkeypatch.setattr(password_reset_module, "BACKGROUND_DELIVERY", False)


@pytest.fixture(autouse=True)
def _clean_notifications() -> Iterator[None]:
    NOTIFICATION_FILE.unlink(missing_ok=True)
    yield
    NOTIFICATION_FILE.unlink(missing_ok=True)


@pytest_asyncio.fixture(autouse=True)
async def _reset_rate_limits() -> AsyncGenerator[None]:
    """Rate-limit counters live in the shared (memory://) pool, not the per-test fake."""
    async with Redis(connection_pool=redis_pool) as redis:
        await redis.flushdb()
    yield


def read_notifications() -> str:
    return NOTIFICATION_FILE.read_text() if NOTIFICATION_FILE.exists() else ""


@pytest.fixture(scope="session")
def database_schema() -> None:
    """MySQL: build the schema once from the migrations (SQLite: per test, below)."""
    if MYSQL_TEST_URL:
        reset_schema()


@pytest_asyncio.fixture
async def db_session(database_schema: None) -> AsyncGenerator[AsyncSession]:
    engine = create_async_engine(TEST_DB_URL)
    if MYSQL_TEST_URL:
        await clear_tables(engine)
    else:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def fake_redis() -> AsyncGenerator[fakeredis.aioredis.FakeRedis]:
    redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    yield redis
    await redis.aclose()


async def _json_api_content_type(request: Request) -> None:
    """Like the portal's fetch(): every state-changing /api/v1 call is JSON, even
    without a body (the API refuses anything else, see ``json_only.py``)."""
    if (
        request.url.path.startswith("/api/v1/")
        and request.method not in ("GET", "HEAD", "OPTIONS")
        and "content-type" not in request.headers
    ):
        request.headers["Content-Type"] = "application/json"


@pytest_asyncio.fixture
async def client(
    db_session: AsyncSession, fake_redis: fakeredis.aioredis.FakeRedis
) -> AsyncGenerator[AsyncClient]:
    async def _override_session() -> AsyncGenerator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_db_session] = _override_session
    app.dependency_overrides[get_redis] = lambda: fake_redis
    transport = ASGITransport(app=app, client=("127.0.0.1", 12345))
    async with AsyncClient(
        transport=transport,
        base_url=PORTAL,
        event_hooks={"request": [_json_api_content_type]},
    ) as ac:
        yield ac
    app.dependency_overrides.clear()


async def login(
    client: AsyncClient,
    username: str = "john",
    password: str = "password",
    **extra: object,
) -> dict:
    resp = await client.post(
        "/api/v1/firstfactor",
        json={"username": username, "password": password, **extra},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()

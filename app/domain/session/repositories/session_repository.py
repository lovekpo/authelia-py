"""Redis store for user sessions.

Keys:
  ``{prefix}:session:{sha256(session_id)}`` — JSON ``UserSessionSchema`` with a TTL.
  ``{prefix}:user-sessions:{username}``    — SET of session keys (for "log out everywhere").

The cookie carries the random session id; Redis only stores its digest, so a leaked
Redis dump does not yield usable cookies.
"""

from __future__ import annotations

import hashlib
import logging

from pydantic import ValidationError
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.domain.session.schemas.session import UserSessionSchema
from app.infrastructure.exceptions import ServiceUnavailableError
from app.infrastructure.i18n import N_

logger = logging.getLogger(__name__)


class SessionStoreUnavailableError(ServiceUnavailableError):
    """Sessions are required to decide anything — fail closed (503)."""

    default_message = N_("Session store unavailable.")


class SessionRepository:
    def __init__(self, redis: Redis, prefix: str) -> None:
        self._redis = redis
        self._prefix = prefix

    def _key(self, session_id: str) -> str:
        digest = hashlib.sha256(session_id.encode()).hexdigest()
        return f"{self._prefix}:session:{digest}"

    def _user_key(self, username: str) -> str:
        return f"{self._prefix}:user-sessions:{username}"

    async def get(self, session_id: str) -> UserSessionSchema | None:
        try:
            raw = await self._redis.get(self._key(session_id))
        except RedisError as exc:
            raise SessionStoreUnavailableError from exc
        if raw is None:
            return None
        try:
            return UserSessionSchema.model_validate_json(raw)
        except ValidationError:
            # Unreadable (e.g. after a format change) → treat as anonymous.
            logger.warning("discarding unreadable session payload")
            return None

    async def save(self, session: UserSessionSchema, ttl_seconds: int) -> None:
        key = self._key(session.session_id)
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.set(key, session.model_dump_json(), ex=max(1, ttl_seconds))
                if session.username:
                    user_key = self._user_key(session.username)
                    pipe.sadd(user_key, key)
                    pipe.expire(user_key, max(1, ttl_seconds), gt=True)
                    pipe.expire(user_key, max(1, ttl_seconds), nx=True)
                await pipe.execute()
        except RedisError as exc:
            raise SessionStoreUnavailableError from exc

    async def delete(self, session_id: str, username: str = "") -> None:
        key = self._key(session_id)
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.delete(key)
                if username:
                    pipe.srem(self._user_key(username), key)
                await pipe.execute()
        except RedisError as exc:
            raise SessionStoreUnavailableError from exc

    async def delete_all_for_user(
        self, username: str, keep_session_id: str = ""
    ) -> int:
        user_key = self._user_key(username)
        keep = self._key(keep_session_id) if keep_session_id else None
        try:
            keys = [k for k in await self._redis.smembers(user_key) if k != keep]
            if keys:
                async with self._redis.pipeline(transaction=True) as pipe:
                    pipe.delete(*keys)
                    pipe.srem(user_key, *keys)
                    await pipe.execute()
        except RedisError as exc:
            raise SessionStoreUnavailableError from exc
        return len(keys)

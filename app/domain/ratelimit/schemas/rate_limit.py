from __future__ import annotations

from pydantic import BaseModel


class RateLimitWindowSchema(BaseModel):
    """One fixed-window counter: ``requests`` allowed per ``period_seconds``."""

    key: str
    period_seconds: int
    requests: int


class RateLimitDecisionSchema(BaseModel):
    allowed: bool
    # Seconds until the most restrictive exceeded window resets (0 when allowed).
    retry_after: int = 0
    # Counters this request consumed (released again if the response is exempt).
    windows: list[RateLimitWindowSchema] = []

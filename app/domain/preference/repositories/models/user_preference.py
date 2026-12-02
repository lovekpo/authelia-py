from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.clock import utcnow
from app.infrastructure.database import Base


class UserPreference(Base):
    __tablename__ = "user_preferences"

    username: Mapped[str] = mapped_column(String(100), primary_key=True)
    # "totp" | "webauthn" | "mobile_push"
    second_factor_method: Mapped[str] = mapped_column(String(32))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, onupdate=utcnow, server_default=func.now()
    )

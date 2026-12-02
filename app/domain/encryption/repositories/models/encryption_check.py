from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database import Base


class EncryptionCheck(Base):
    """A known value encrypted with the storage key: proves the configured key is the
    one the data was written with (checked at startup and before a key change)."""

    __tablename__ = "encryption_checks"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[bytes] = mapped_column(LargeBinary)
    updated_at: Mapped[datetime] = mapped_column(DateTime)

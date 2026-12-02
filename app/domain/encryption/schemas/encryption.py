from __future__ import annotations

from pydantic import BaseModel


class EncryptedColumnReportSchema(BaseModel):
    column: str  # "table.column"
    total: int
    invalid: int  # rows the key cannot decrypt


class EncryptionReportSchema(BaseModel):
    # None: no check value stored yet (fresh database or never verified).
    key_matches_check: bool | None
    columns: list[EncryptedColumnReportSchema]

    @property
    def valid(self) -> bool:
        return self.key_matches_check is not False and not any(
            c.invalid for c in self.columns
        )

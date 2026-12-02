from __future__ import annotations

from pydantic import BaseModel


class EmailMessageSchema(BaseModel):
    recipient: str
    recipient_name: str = ""
    subject: str
    text_body: str
    html_body: str

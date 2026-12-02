from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class DuoDeviceSchema(BaseModel):
    device: str
    display_name: str = ""
    capabilities: list[str] = []


class DuoPreferenceSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    username: str
    device: str
    method: str


class DuoPreAuthSchema(BaseModel):
    """Duo /preauth result: allow | auth | deny | enroll."""

    result: str
    devices: list[DuoDeviceSchema] = []
    enroll_url: str | None = None
    status_msg: str = ""


class DuoSignResultSchema(BaseModel):
    result: Literal["allow", "deny", "enroll", "select"]
    enroll_url: str | None = None
    devices: list[DuoDeviceSchema] = []


class DuoDevicesSchema(BaseModel):
    result: str
    devices: list[DuoDeviceSchema] = []
    enroll_url: str | None = None

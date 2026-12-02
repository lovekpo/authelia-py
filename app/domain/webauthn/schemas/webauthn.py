from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class WebAuthnCredentialSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    rp_id: str
    description: str
    credential_id: str
    public_key: bytes
    sign_count: int
    aaguid: str
    attestation_type: str
    transports: str
    backup_eligible: bool
    backup_state: bool
    discoverable: bool
    created_at: datetime | None = None
    last_used_at: datetime | None = None

    @property
    def transport_list(self) -> list[str]:
        return [t for t in self.transports.split(",") if t]


class NewWebAuthnCredentialSchema(BaseModel):
    username: str
    rp_id: str
    description: str
    credential_id: str
    public_key: bytes
    sign_count: int
    aaguid: str
    attestation_type: str
    transports: list[str]
    backup_eligible: bool
    backup_state: bool
    discoverable: bool


class WebAuthnAssertionResultSchema(BaseModel):
    username: str
    user_verified: bool


class RelyingPartySchema(BaseModel):
    """The WebAuthn relying party for one cookie domain."""

    id: str
    name: str
    origin: str

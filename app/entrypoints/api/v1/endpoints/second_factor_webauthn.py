from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response

from app.entrypoints.api.dependencies import (
    CookieResolverDep,
    ElevatedSession,
    OneFactorSession,
    RelyingParty,
    RequestContext,
    SessionServiceDep,
    WebAuthnServiceDep,
)
from app.entrypoints.api.v1.endpoints.second_factor_totp import (
    MethodDisabledError,
    complete_second_factor,
)
from app.entrypoints.api.v1.schemas.requests import (
    WebAuthnCredentialUpdateRequestSchema,
    WebAuthnRegisterFinishRequestSchema,
    WebAuthnRegisterStartRequestSchema,
    WebAuthnSignRequestSchema,
)
from app.entrypoints.api.v1.schemas.responses import (
    RedirectResponseSchema,
    WebAuthnCredentialResponseSchema,
)
from app.infrastructure.config import settings


def require_webauthn_enabled() -> None:
    if settings.webauthn.disable:
        raise MethodDisabledError


router = APIRouter(
    prefix="/secondfactor/webauthn",
    tags=["second factor: webauthn"],
    dependencies=[Depends(require_webauthn_enabled)],
)


@router.get("")
async def assertion_options(
    session: OneFactorSession, webauthn: WebAuthnServiceDep, rp: RelyingParty
) -> dict[str, Any]:
    return await webauthn.assertion_options(session, rp)


@router.post("")
async def sign_webauthn(
    body: WebAuthnSignRequestSchema,
    response: Response,
    request: Request,
    session: OneFactorSession,
    webauthn: WebAuthnServiceDep,
    sessions: SessionServiceDep,
    resolver: CookieResolverDep,
    rp: RelyingParty,
    context: RequestContext,
) -> RedirectResponseSchema:
    result = await webauthn.verify_assertion(session, rp, body.credential, context)
    amr = ["hwk", "user"] if result.user_verified else ["hwk"]
    return await complete_second_factor(
        response, request, sessions, session, amr, body.target_url, resolver
    )


@router.get("/credentials")
async def list_credentials(
    session: OneFactorSession, webauthn: WebAuthnServiceDep
) -> list[WebAuthnCredentialResponseSchema]:
    return [
        WebAuthnCredentialResponseSchema(
            id=c.id,
            description=c.description,
            created_at=c.created_at,
            last_used_at=c.last_used_at,
            aaguid=c.aaguid,
            attestation_type=c.attestation_type,
            transports=c.transport_list,
            backup_eligible=c.backup_eligible,
            backup_state=c.backup_state,
        )
        for c in await webauthn.list_credentials(session.username)
    ]


@router.put("/credential/register")
async def registration_options(
    body: WebAuthnRegisterStartRequestSchema,
    session: ElevatedSession,
    webauthn: WebAuthnServiceDep,
    rp: RelyingParty,
) -> dict[str, Any]:
    return await webauthn.registration_options(session, rp, body.description)


@router.post("/credential/register", status_code=201)
async def finish_registration(
    body: WebAuthnRegisterFinishRequestSchema,
    session: ElevatedSession,
    webauthn: WebAuthnServiceDep,
    rp: RelyingParty,
) -> None:
    await webauthn.finish_registration(session, rp, body.credential)


@router.put("/credential/{credential_id}", status_code=204)
async def rename_credential(
    credential_id: int,
    body: WebAuthnCredentialUpdateRequestSchema,
    session: OneFactorSession,
    webauthn: WebAuthnServiceDep,
) -> None:
    await webauthn.rename(session.username, credential_id, body.description)


@router.delete("/credential/{credential_id}", status_code=204)
async def delete_credential(
    credential_id: int, session: ElevatedSession, webauthn: WebAuthnServiceDep
) -> None:
    await webauthn.delete(session, credential_id)

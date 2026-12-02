from fastapi import APIRouter, Depends

from app.entrypoints.api.oidc import consent, endpoints
from app.entrypoints.api.oidc.dependencies import require_oidc

# Every route 404s when identity_providers.oidc is not configured.
oidc_router = APIRouter(dependencies=[Depends(require_oidc)])
oidc_router.include_router(endpoints.router)
oidc_router.include_router(consent.router)

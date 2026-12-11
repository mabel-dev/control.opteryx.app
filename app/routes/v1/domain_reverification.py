"""`POST /v1/internal/domains/reverify` - run domain re-verification once.

Called by a scheduler, daily, with a Google OIDC token from an allow-listed
service account (`require_reverification_caller`). No person calls it and no
user token opens it. What one run does is `app.domain_reverification.run`;
this module only authenticates the caller and hands back the run's counts.

A run is safe to repeat, to overlap and to miss: claims are re-checked at most
once per `DOMAIN_REVERIFY_INTERVAL_HOURS`, each transition is a transaction
that stands down if the claim moved, and notices are idempotent per stage.
"""

from fastapi import APIRouter
from fastapi import Depends
from fastapi import status

from app import domain_reverification
from app.auth.deps import require_reverification_caller
from app.docs import docs_metadata
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config

router = APIRouter(tags=["Domains"])


# Scheduler-only, so it is left out of the public API reference.
@router.post(
    "/v1/internal/domains/reverify",
    status_code=status.HTTP_200_OK,
    **docs_metadata(public=False),
)
def reverify_domains(caller: str = Depends(require_reverification_caller)) -> dict:
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    return domain_reverification.run(db)

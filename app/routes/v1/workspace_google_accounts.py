"""`POST /v1/internal/workspace-accounts/delete-unused` - run the cleanup once.

Called daily by xb500 with a Google OIDC token (`require_account_cleanup_caller`). What a
run does is `app.workspace_google_accounts.delete_unused`. It is safe to repeat or miss.
"""

from fastapi import APIRouter
from fastapi import Depends

from app import workspace_google_accounts
from app.auth.deps import require_account_cleanup_caller
from app.docs import docs_metadata
from app.routes.v1.workspace_catalog import _binding_lib
from app.routes.v1.workspace_catalog import _catalogs_db

router = APIRouter(tags=["Workspace Catalog"])


# Scheduler-only, so it is left out of the public API reference.
@router.post("/v1/internal/workspace-accounts/delete-unused", **docs_metadata(public=False))
def delete_unused_accounts(caller: str = Depends(require_account_cleanup_caller)) -> dict:
    return workspace_google_accounts.delete_unused(
        _catalogs_db(), _binding_lib().GOOGLE_SERVICE_ACCOUNT_PROPERTY
    )

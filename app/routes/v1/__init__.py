from fastapi import APIRouter

from .access import router as access_router
from .accounts import router as accounts_router
from .catalog_kinds import router as catalog_kinds_router
from .domains import router as domains_router
from .favourites import router as favourites_router
from .health import router as health_router
from .idp_policy import router as idp_policy_router
from .invoices import router as invoices_router
from .members import router as members_router
from .notebooks import router as notebooks_router
from .notifications import router as notifications_router
from .payment_methods import router as payment_methods_router
from .service_accounts import router as service_accounts_router
from .stripe_webhook import router as stripe_webhook_router
from .workspace_catalog import router as workspace_catalog_router
from .workspaces import router as workspaces_router

router = APIRouter()

# Account administration and commerce (from billing.opteryx). These modules
# declare their full paths inline - `/v1/accounts`, `/v1/invoices`,
# `/v1/workspaces` - rather than using a router prefix.
router.include_router(accounts_router)
router.include_router(members_router)
router.include_router(payment_methods_router)
router.include_router(service_accounts_router)
router.include_router(invoices_router)
router.include_router(stripe_webhook_router)
router.include_router(workspaces_router)
# Which catalog service backs a workspace (`/v1/workspaces/{name}/catalog`) -
# a static trailing segment, so it composes with the `/v1/workspaces/{name}`
# routes above without shadowing them.
router.include_router(workspace_catalog_router)
# Starring a workspace (`/v1/workspaces/{name}/favourite`) - another static
# trailing segment, so it composes with `/v1/workspaces/{name}` the same way
# the catalog routes do. The only write path for a favourite; the read is the
# odata service document's.
router.include_router(favourites_router)
# What catalog kinds this deployment offers and what each one's form needs
# (`/v1/catalog-kinds`), plus nothing workspace-scoped - it is what a create
# form reads BEFORE any workspace exists.
router.include_router(catalog_kinds_router)

# Sign-in requirements and the domain claims that back them. Mounted after
# `accounts_router` so the static `/v1/accounts/{id}/idp-policy` segments are
# registered alongside, not shadowed by, `/v1/accounts/{account_id}`.
router.include_router(idp_policy_router)
router.include_router(domains_router)

# Access control (from policy.opteryx). `access.py` mounts itself under a
# router prefix of `/v1/access`, so its paths do not collide with the
# `/v1/accounts` routes above despite the shared "acc" stem.
router.include_router(access_router)

# The bell feed (`/v1/notifications`). Static-segment paths only, and none of
# them take a recipient - the feed is resolved from the caller's token.
router.include_router(notifications_router)

# Notebook definitions (`/v1/workspaces/{workspace}/notebooks[/{name}]`),
# stored in each workspace's `$notebooks` document. Static trailing segment,
# like the catalog and favourite routes. The one route family here that an
# anonymous caller can reach, and only for `demo`.
router.include_router(notebooks_router)

router.include_router(health_router)

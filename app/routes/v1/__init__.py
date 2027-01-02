from fastapi import APIRouter

from .accounts import router as accounts_router
from .catalog_kinds import router as catalog_kinds_router
from .domain_affected import router as domain_affected_router
from .domain_join import router as domain_join_router
from .domain_reverification import router as domain_reverification_router
from .workspace_google_accounts import router as workspace_google_accounts_router
from .domains import router as domains_router
from .favourites import router as favourites_router
from .health import router as health_router
from .idp_policy import router as idp_policy_router
from .invoices import router as invoices_router
from .members import router as members_router
from .fieldnotes import router as fieldnotes_router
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
router.include_router(workspace_google_accounts_router)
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
router.include_router(domain_join_router)
router.include_router(domain_affected_router)
router.include_router(domain_reverification_router)

# The bell feed (`/v1/notifications`). Static-segment paths only, and none of
# them take a recipient - the feed is resolved from the caller's token.
router.include_router(notifications_router)

# Fieldnote definitions (`/v1/workspaces/{workspace}/fieldnotes[/{name}]`,
# and the deprecated `/notebooks` alias), stored in each workspace's
# `$fieldnotes` document. Static trailing segment,
# like the catalog and favourite routes. The one route family here that an
# anonymous caller can reach, and only for what is published to `anonymous`.
router.include_router(fieldnotes_router)

router.include_router(health_router)

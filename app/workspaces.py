"""Firestore schema/access helpers for `workspaces`, plus the `opteryx_catalog`
handle construction used to write namespace-level soft-delete state and read
the lock (delete-protection) state alongside it. The lock itself is only ever
set/cleared from SQL against the workspace
(`ALTER WORKSPACE <name> SET delete_protection TO OFF`), never by this
service.

WHO PAYS FOR A WORKSPACE IS A PROPERTY OF THE WORKSPACE, and it lives with
the workspace: `$properties['billing-account-id']` on the namespace in the
`catalogs` Firestore database is the truth, and `{name}/$billing/billing-account`
beside it is the copy a collection-group query can reach across every
workspace at once (`opteryx_catalog.billing_index`). The two are written in
ONE batch by `OpteryxCatalog.set_billing_account`, which is what
`provision_catalog_namespace` calls. "Which workspaces bill to this account?"
is answered by `workspaces_billed_to_account` below, from that index. See
docs/design/workspace-billing-on-the-namespace.md.

`workspaces/{name}` in this service's own `(default)` database is the record
that used to hold this, and it is still WRITTEN on create - dual-write, so the
old readers can be put back if the index turns out wrong - but nothing in this
service reads it any more. It is scheduled for deletion once the storage-
billing attribution sweep (xb500.opteryx) has read the index across a full
billing period and agreed with it; see the design doc's sequencing, step 6.
Its `members` array in particular was never updated after creation and must
not be read as who owns the workspace: the live grants in
`{name}/$policies/access` are.

Lock/soft-delete state (`locked-by`, the two guards) is also on `$properties`,
managed by the `opteryx_catalog` library. This module reads it; it never
writes it - that is `ALTER WORKSPACE`, from SQL.

`provision_catalog_namespace` is the write billing.opteryx was missing: a
workspace exists in the catalog namespace and in policy.opteryx's grants, and
until that function existed the create flow wrote only a billing record, so
`opteryx_catalog` raised `WorkspaceNotFound` on the first `CREATE TABLE` in a
workspace this API had reported as created. See the create route's docstring
for the order the writes happen in.

Mirrors `app/billing_accounts.py`'s shape: ref helpers + doc-shape
constructors, no route logic. Routes live in `app/routes/v1/workspaces.py`.

Workspace deletion itself is DROP WORKSPACE, a SQL statement against
opteryx-core, not a billing.opteryx route - see
`opteryx_catalog.opteryx_catalog.OpteryxCatalog.drop_workspace`. This module
has no lifecycle surface beyond reading the two guard flags and `locked-by`.
"""

import os
import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from opteryx_catalog import OpteryxCatalog
from opteryx_catalog.billing_index import clear_billing_index
from opteryx_catalog.billing_index import workspaces_billed_to

from opteryx_shared_services.config import get_config
from app.core import _get_firestore_client

WORKSPACES_COLLECTION = "workspaces"

# The `$properties` document is what makes a workspace exist as far as
# `opteryx_catalog` is concerned: a Firestore collection exists only by virtue
# of its documents, so `catalogs/{name}/$properties` IS the namespace. Named
# here because this module both reads it (reservations, claims) and writes it
# (provisioning), and `scripts/reserve_workspace_names.py` addresses the same
# document by the same name.
PROPERTIES_DOC = "$properties"

# The owning billing account, stamped onto `$properties` at provisioning time.
# `OpteryxCatalog.__init__` seeds this as None; left that way the two records
# disagree - billing.opteryx says the workspace bills to an account, the
# catalog says nothing - and `scripts/reserve_workspace_names.py` reads exactly
# this field to decide whether a name is already a real workspace rather than
# one it may reserve.
BILLING_ACCOUNT_PROPERTY = "billing-account-id"

# Marker on a `$properties` document that holds a name without it being a real
# workspace. Written by `scripts/reserve_workspace_names.py`. This is the
# authoritative location: that script writes into the `catalogs` database, so a
# reservation is only ever visible from here.
CATALOG_RESERVED_MARKER = "reserved"

# Stamped onto `$properties` when a workspace is created from a template
# (`PUT /v1/workspaces/{name}` with `template`/`template_version`), so the
# workspace says afterwards what it was made as.
TEMPLATE_PROPERTY = "template"
TEMPLATE_VERSION_PROPERTY = "template-version"

# Epoch ms before which nobody may be GRANTed access to this workspace. Written
# only when a template create was let through the billing-account age gate
# (`billing_eligible_at`); the value is the creator's own `eligible_at`, so the
# hold ends exactly when their gate would have. opteryx-access's
# `PermissionsCapability.apply_grant` reads it and refuses GRANT until then.
# The name is opteryx-access's `GRANT_HOLD_PROPERTY`; the two must agree.
GRANTS_HELD_UNTIL_PROPERTY = "grants-held-until-ms"

# The Firestore database `opteryx_catalog`/`policy.opteryx` already share for
# namespace-level metadata - see policy.opteryx's app/routes/v1/access.py,
# which resolves the same database from FIRESTORE_DATABASE for the same
# lock/delete state this module reads.
_CATALOG_FIRESTORE_DATABASE_ENV = "FIRESTORE_DATABASE"
_CATALOG_FIRESTORE_DATABASE_DEFAULT = "catalogs"


def _workspaces_collection(db):
    return db.collection(WORKSPACES_COLLECTION)


def _workspace_ref(db, name: str):
    return _workspaces_collection(db).document(name)


def new_workspace_doc(billing_account: str, members: List[Dict[str, str]]) -> Dict[str, Any]:
    """Shape for a new `workspaces/{name}` document.

    `members` is `[{identity, role}]`, populated explicitly at creation time
    (api-v2.md: "explicit add-user/add-role step ... rather than
    auto-populating every account billing_admin as owner").
    """
    return {
        "billing_account": billing_account,
        "members": [{"identity": m["identity"], "role": m["role"]} for m in members],
        "created_at": int(time.time() * 1000),
    }


def _catalog_project() -> Optional[str]:
    return (
        get_config("FIRESTORE_PROJECT_ID")
        or os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
        or None
    )


def _catalog_database() -> str:
    return get_config(_CATALOG_FIRESTORE_DATABASE_ENV, _CATALOG_FIRESTORE_DATABASE_DEFAULT)


def build_catalog(workspace: str, include_deleted: bool = False):
    """Construct an `opteryx_catalog.OpteryxCatalog` handle for `workspace`,
    reading the `catalogs` Firestore database (not this service's own
    `(default)` database).

    `include_deleted` is accepted for source compatibility but is inert -
    `OpteryxCatalog.__init__` no longer gates construction on a legacy
    `deleted-at-ms` field (DROP WORKSPACE replaced the soft-delete model
    that field belonged to, deleting the `$properties` doc outright instead
    of flagging it); every caller here can pass either value.
    """
    return OpteryxCatalog(
        workspace,
        include_deleted=include_deleted,
        firestore_project=_catalog_project(),
        firestore_database=_catalog_database(),
    )


class CatalogProvisioningFailed(Exception):
    """`provision_catalog_namespace` could not confirm the namespace exists.

    Raised only after a read-back has shown the write did not land, so a caller
    can treat it as "the workspace was NOT created" without further checking.
    """


class BillingIndexUnavailable(Exception):
    """The billing index could not be queried, so who bills to an account is
    UNKNOWN - which is not the same as "nobody".

    Mirrors `CatalogProvisioningFailed`: a named failure a route can translate
    into a 504 without catching everything, rather than a store module reaching
    for `HTTPException` (no module outside `app/routes/` raises one).

    Worth its own type because the empty list is a legitimate and common answer
    here - a new account has no workspaces - and the two must not be confusable.
    `delete_account`'s guard deactivates an account when the answer is empty.
    """


def read_catalog_properties(name: str) -> Optional[Dict[str, Any]]:
    """The raw `catalogs/{name}/$properties` document, or None if absent.

    Deliberately a plain Firestore read rather than `build_catalog(...)` +
    `get_workspace_properties(...)`. The constructor is a decision point - it
    raises `WorkspaceNotFound` for an absent workspace - and the create path
    needs to *inspect* that rather than be refused by it: "absent" is the
    happy path there. Reading the document directly answers
    reserved/claimed/free (and whether it still carries a legacy
    `deleted-at-ms`, which the create route refuses to silently resurrect -
    see `test_create_refuses_a_name_inside_a_soft_delete_grace_window`) in
    one round trip with no exception dance, and cannot provision anything as
    a side effect.
    """
    db = _get_firestore_client(_catalog_database())
    snap = db.collection(name).document(PROPERTIES_DOC).get()
    if not snap.exists:
        return None
    return snap.to_dict() or {}


def provision_catalog_namespace(name: str, billing_account: str, author: str) -> Dict[str, Any]:
    """Create the `catalogs/{name}` namespace and stamp its owning account.

    This is the write billing.opteryx was missing: until it existed the create
    flow wrote only its own billing record and the grants, so
    `OpteryxCatalog.__init__` raised `WorkspaceNotFound` on the first
    `CREATE TABLE` in a workspace the API had reported as created.

    `create_if_missing=True` is the sanctioned provisioning path; the
    constructor otherwise refuses on purpose, so a mistyped workspace name in a
    query cannot conjure an empty workspace.

    NOT a bare constructor call, for two reasons:

      - The constructor's seeding write is best-effort: it swallows Firestore
        errors (`logger.debug("Could not seed $properties ...")`) and its
        existence *read* failing routes past provisioning entirely, so a handle
        coming back is not evidence that anything was written. Trusting it
        would rebuild the very bug this function exists to close, just behind a
        rarer failure.
      - `billing-account-id` needs stamping regardless (see the constant), and
        `set_billing_account` writes it with `set(merge=True)`, which raises
        rather than swallows and creates the document if the constructor's
        write did not land. That makes it, not the constructor, the
        load-bearing write - and it carries the billing index in the same
        batch, so the truth and the copy the account listing queries cannot
        land separately.

    The read-back is what lets this return "provisioned" as a fact rather than
    a hope; `CatalogProvisioningFailed` means nothing downstream should run.
    """
    catalog = OpteryxCatalog(
        name,
        firestore_project=_catalog_project(),
        firestore_database=_catalog_database(),
        create_if_missing=True,
    )
    catalog.set_billing_account(billing_account, author=author)

    # `owner` is deliberately left unset. It is a single field and a workspace
    # is created with a member *list* that may hold several owners, so stamping
    # one of them would misreport the others. The grants genesis writes to
    # `{name}/$policies/access` are the record of who owns this workspace.

    props = catalog.get_workspace_properties()
    if props.get(BILLING_ACCOUNT_PROPERTY) != billing_account:
        raise CatalogProvisioningFailed(
            f"wrote {PROPERTIES_DOC} for workspace {name!r} but read back "
            f"{BILLING_ACCOUNT_PROPERTY}={props.get(BILLING_ACCOUNT_PROPERTY)!r}"
        )
    return props


def stamp_template_properties(
    name: str, template: str, version: int, grants_held_until_ms: Optional[int]
) -> None:
    """Record on `catalogs/{name}/$properties` the template a workspace was made from.

    `grants_held_until_ms` is set only when the create was exempted from the
    age gate (see `GRANTS_HELD_UNTIL_PROPERTY`). Merged, so it adds to what
    provisioning wrote and never replaces it; and it raises rather than
    swallows, because a hold that silently failed to land would leave an
    exempted workspace shareable from minute 0.

    Called after provisioning and before genesis: the hold has to exist before
    the owner holds the grants that would let them GRANT.
    """
    fields: Dict[str, Any] = {TEMPLATE_PROPERTY: template, TEMPLATE_VERSION_PROPERTY: version}
    if grants_held_until_ms is not None:
        fields[GRANTS_HELD_UNTIL_PROPERTY] = grants_held_until_ms
    db = _get_firestore_client(_catalog_database())
    db.collection(name).document(PROPERTIES_DOC).set(fields, merge=True)


def release_catalog_namespace(name: str) -> None:
    """Delete `catalogs/{name}/$properties`, undoing a provisioning.

    NARROW ON PURPOSE. The only sanctioned caller is the create path, undoing
    a `provision_catalog_namespace` it made moments earlier in the same request
    and only when it also observed the document absent beforehand - i.e. when
    deleting restores exactly the state it found. It is not a workspace-delete:
    that is DROP WORKSPACE, a SQL statement against opteryx-core (see
    `opteryx_catalog.opteryx_catalog.OpteryxCatalog.drop_workspace`), not a
    billing.opteryx route.

    Deletes only the `$properties` document and the billing index that
    provisioning wrote beside it, never any dataset documents under the
    workspace. A namespace that has had a dataset created in it is past the
    point this could apply to.

    The index first: it is what the account listing is driven by, and a crash
    between the two must leave a workspace that is merely un-indexed (the
    backfill's case) rather than an index pointing at nothing.
    """
    db = _get_firestore_client(_catalog_database())
    clear_billing_index(db, name)
    db.collection(name).document(PROPERTIES_DOC).delete()


def workspaces_billed_to_account(account_id: str, limit: Optional[int] = None) -> List[str]:
    """Every workspace whose billing index points at `account_id`, by name.

    ONE collection-group query against the catalogs database - see
    `opteryx_catalog.billing_index` for the shape and the index it needs. This
    is the read that `workspaces/{name}` in the default database used to
    answer with `where("billing_account", "==", ...)`; the answer now comes
    from beside the truth instead of from a copy in another database that
    nothing kept in step with it.

    `limit=1` is the account-deactivation guard's question.

    Raises `BillingIndexUnavailable` rather than returning `[]` when the query
    itself fails. The collection-group-scoped index on `billing-account.
    account_id` is the entire mechanism (opteryx-infra `firestore-terraform`,
    `billing_account_id`), and a missing or still-building one comes back as
    `FailedPrecondition` - which, swallowed, would read as "this account has no
    workspaces" and let the deactivation guard through.
    """
    try:
        return workspaces_billed_to(
            _get_firestore_client(_catalog_database()), account_id, limit=limit
        )
    except Exception as exc:
        raise BillingIndexUnavailable(
            f"could not query the billing index for account {account_id!r}: {exc}"
        ) from exc


def get_workspace_properties(catalog) -> Dict[str, Any]:
    """Read the workspace's `$properties` doc off a constructed catalog
    handle - `locked-by`/`locked-at-ms`/`deleted-at-ms`/`deleted-by`, plus
    the `deletion_protection`/`egress_protection` guards (see
    `guard_is_on`).

    `opteryx_catalog` doesn't expose a public accessor for this - only the
    private `_catalog_ref` attribute - so this reaches into it directly,
    the same way the library's own lifecycle methods do internally (e.g.
    `opteryx_catalog.py`'s `drop_workspace`). Worth a public
    `get_properties()`-style method upstream at some point; not blocking.
    """
    snap = catalog._catalog_ref.document("$properties").get()
    if not snap.exists:
        return {}
    return snap.to_dict() or {}


# The two workspace guard flags, written by
# `ALTER WORKSPACE <name> SET <property> TO ON|OFF` and enforced inside
# opteryx-catalog. Named here so the listing can report them: they are NOT
# `locked-by`, which is the separate two-person asset lock this module
# already forwards, and reading one for the other is exactly the mix-up this
# exists to stop.
DELETION_PROTECTION_PROPERTY = "deletion_protection"
EGRESS_PROTECTION_PROPERTY = "egress_protection"


def guard_is_on(properties: Dict[str, Any], name: str) -> bool:
    """Whether a workspace guard flag is on, tri-state resolved.

    Mirrors `opteryx_catalog.opteryx_catalog._guard_is_on`, which is the
    enforcing copy and therefore the definition; it's private, so rather than
    import it this restates the one rule it has and stays a line-for-line
    match. Both guards default to protecting: unset (or no `$properties` doc
    at all) means ON, and only an explicit falsey value turns one off. Any
    other stored value keeps the guard on, so a hand-written "OFF" string
    fails closed rather than silently clearing it.

    Resolving here rather than forwarding the raw tri-state is deliberate.
    Callers want to know whether the workspace is protected, and every one
    that got the raw value would have to re-derive "unset means on" for
    itself - a rule that is not guessable from the value and is unsafe to get
    backwards.
    """
    value = properties.get(name)
    if value is None:
        return True
    return bool(value)

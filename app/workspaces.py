"""Firestore schema/access helpers for `workspaces`, plus the `opteryx_catalog`
handle construction used to write namespace-level soft-delete state and read
the lock (delete-protection) state alongside it. The lock itself is only ever
set/cleared from SQL against the workspace
(`ALTER WORKSPACE <name> SET delete_protection TO OFF`), never by this
service.

Document shapes match docs/design/api-v2.md's Data model section
(`workspaces/{name}`). Deliberately does NOT include lock/soft-delete state
(`locked_by`/`locked_at`/`deleted_at`) - per api-v2.md's "Soft-delete
visibility" section, that state lives on the namespace's own `$properties`
document in the `catalogs` Firestore database (the one `policy.opteryx` and
`opteryx_catalog` already share), managed by the `opteryx_catalog` library,
not here. This module only owns the fields that are genuinely
billing.opteryx's own concern: `billing_account`, `members`.

The one exception is workspace *creation*, which does write to that database:
`provision_catalog_namespace` creates the `catalogs/{name}/$properties`
document and stamps `billing-account-id` on it. That is not a widening of
scope so much as the completion of it - a workspace exists in three places
(this service's document, policy.opteryx's grants, and the catalog namespace),
and until that function existed the create flow wrote only the first two, so
`opteryx_catalog` raised `WorkspaceNotFound` on the first `CREATE TABLE` in a
workspace this API had reported as created. See the create route's docstring
for why the three writes happen in the order they do.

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

# The Firestore database `opteryx_catalog`/`policy.opteryx` already share for
# namespace-level metadata - see policy.opteryx's app/routes/v1/access.py,
# which hardcodes `_get_firestore_client(database="catalogs")` for the same
# lock/delete state this module reads. Overridable via FIRESTORE_DATABASE for
# parity with how describe.opteryx's `_get_catalog_client` resolves this.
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

    This is the write billing.opteryx was missing. A workspace exists in three
    places - this service's `workspaces/{name}` doc, policy.opteryx's grants,
    and the catalog namespace - and until now the create flow wrote only the
    first two, so `OpteryxCatalog.__init__` raised `WorkspaceNotFound` on the
    first `CREATE TABLE` in a workspace the API had reported as created.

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
        `set_workspace_properties` uses `set(merge=True)`, which raises rather
        than swallows and creates the document if the constructor's write did
        not land. That makes it, not the constructor, the load-bearing write.

    The read-back is what lets this return "provisioned" as a fact rather than
    a hope; `CatalogProvisioningFailed` means nothing downstream should run.
    """
    catalog = OpteryxCatalog(
        name,
        firestore_project=_catalog_project(),
        firestore_database=_catalog_database(),
        create_if_missing=True,
    )
    catalog.set_workspace_properties({BILLING_ACCOUNT_PROPERTY: billing_account}, author=author)

    # `owner` is deliberately left unset. It is a single field and a workspace
    # is created with a member *list* that may hold several owners, so stamping
    # one of them would misreport the others. The member list in
    # `workspaces/{name}` is the record of who owns this workspace.

    props = catalog.get_workspace_properties()
    if props.get(BILLING_ACCOUNT_PROPERTY) != billing_account:
        raise CatalogProvisioningFailed(
            f"wrote {PROPERTIES_DOC} for workspace {name!r} but read back "
            f"{BILLING_ACCOUNT_PROPERTY}={props.get(BILLING_ACCOUNT_PROPERTY)!r}"
        )
    return props


def release_catalog_namespace(name: str) -> None:
    """Delete `catalogs/{name}/$properties`, undoing a provisioning.

    NARROW ON PURPOSE. The only sanctioned caller is the create path, undoing
    a `provision_catalog_namespace` it made moments earlier in the same request
    and only when it also observed the document absent beforehand - i.e. when
    deleting restores exactly the state it found. It is not a workspace-delete:
    that is DROP WORKSPACE, a SQL statement against opteryx-core (see
    `opteryx_catalog.opteryx_catalog.OpteryxCatalog.drop_workspace`), not a
    billing.opteryx route.

    Deletes only the `$properties` document, never any dataset documents under
    the workspace. A namespace that has had a dataset created in it is past the
    point this could apply to.
    """
    db = _get_firestore_client(_catalog_database())
    db.collection(name).document(PROPERTIES_DOC).delete()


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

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

Mirrors `app/billing_accounts.py`'s shape: ref helpers + doc-shape
constructors, no route logic. Routes live in `app/routes/v1/workspaces.py`
(BILL-5/BILL-6).

--------------------------------------------------------------------------
Version-pin gap (flagged, not blocking - see implementation-tickets.md's
BILL-5/BILL-6 entries)
--------------------------------------------------------------------------
This module is written against the workspace lifecycle API documented in
docs/design/api-v2.md and implementation-tickets.md's CAT-1/CAT-2 entries:
`OpteryxCatalog(..., include_deleted=...)`, `soft_delete_workspace()`,
`restore_workspace()`, and the
`opteryx_catalog.exceptions.WorkspaceDeleted` exception. As of this writing
those exist only as an *uncommitted local pass* in the sibling
`opteryx-catalog` checkout - the `opteryx-catalog==0.4.*` pin in
this repo's `pyproject.toml` resolves to `0.4.73`, published before that
work landed. Confirmed directly in this environment: `WorkspaceDeleted`
does not exist in `opteryx_catalog.exceptions`, and
`OpteryxCatalog.__init__` has no `include_deleted` parameter, and neither
lifecycle method exists on the class.

Rather than block on that release, this module:
  - Falls back to a locally-defined `WorkspaceDeleted` stand-in if the real
    one isn't importable (`_import_workspace_deleted` below), so the module
    itself always imports cleanly regardless of which `opteryx-catalog`
    version is installed.
  - `build_catalog()` tries the new `include_deleted` kwarg first and falls
    back to the old constructor signature on `TypeError` - correct-enough
    against the old package, since soft-delete doesn't exist there either,
    so no workspace can genuinely be in a deleted state to hide.
  - `call_lifecycle_method()` checks the method actually exists on the
    catalog instance before calling it, raising a clear 501 instead of an
    unhandled `AttributeError` if it doesn't (see
    `app/routes/v1/workspaces.py`).

Once the `opteryx-catalog` pin is bumped to a release containing CAT-1/
CAT-2, all of the above continues to work unchanged (the "new" branch is
just always taken) - the fallbacks are dead code at that point, safe to
delete, not required to.
"""

import os
import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from opteryx_catalog import OpteryxCatalog

from app.config_client import get_config

WORKSPACES_COLLECTION = "workspaces"

# The Firestore database `opteryx_catalog`/`policy.opteryx` already share for
# namespace-level metadata - see policy.opteryx's app/routes/v1/access.py,
# which hardcodes `_get_firestore_client(database="catalogs")` for the same
# lock/delete state this module reads. Overridable via FIRESTORE_DATABASE for
# parity with how describe.opteryx's `_get_catalog_client` resolves this.
_CATALOG_FIRESTORE_DATABASE_ENV = "FIRESTORE_DATABASE"
_CATALOG_FIRESTORE_DATABASE_DEFAULT = "catalogs"


def _import_workspace_deleted():
    """Return `opteryx_catalog.exceptions.WorkspaceDeleted`, or a local
    stand-in if the installed `opteryx-catalog` version predates it - see
    this module's docstring.
    """
    try:
        from opteryx_catalog.exceptions import WorkspaceDeleted as _Real

        return _Real
    except ImportError:  # pragma: no cover - exercised only against old pin

        class WorkspaceDeleted(Exception):
            """Fallback stand-in - see app/workspaces.py's module docstring."""

        return WorkspaceDeleted


WorkspaceDeleted = _import_workspace_deleted()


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

    `include_deleted=True` is required to obtain a handle for a
    soft-deleted workspace (the manage-listing and restore paths); the
    default `False` matches every other consumer's fail-closed behavior -
    raises `WorkspaceDeleted` if the workspace has been soft-deleted.

    See this module's docstring for the `TypeError` fallback - the
    installed `opteryx-catalog` version may not support `include_deleted`
    yet.
    """
    kwargs = dict(
        firestore_project=_catalog_project(),
        firestore_database=_catalog_database(),
    )
    try:
        return OpteryxCatalog(workspace, include_deleted=include_deleted, **kwargs)
    except TypeError:
        return OpteryxCatalog(workspace, **kwargs)


def get_workspace_properties(catalog) -> Dict[str, Any]:
    """Read the workspace's `$properties` doc off a constructed catalog
    handle - `locked-by`/`locked-at-ms`/`deleted-at-ms`/`deleted-by`, plus
    the `deletion_protection`/`egress_protection` guards (see
    `guard_is_on`).

    `opteryx_catalog` doesn't expose a public accessor for this - only the
    private `_catalog_ref` attribute - so this reaches into it directly,
    the same way the library's own lifecycle methods do internally
    (`opteryx_catalog.py`'s `soft_delete_workspace`/etc). Worth a public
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


def call_lifecycle_method(catalog, method_name: str, **kwargs):
    """Call one of the workspace lifecycle methods
    (`soft_delete_workspace`/`restore_workspace`) on a constructed catalog
    handle.

    Indirected through here (rather than calling `catalog.<name>()`
    directly from the route handlers) so a missing method - the installed
    `opteryx-catalog` version predating CAT-2, see this module's docstring -
    surfaces as a clear, deliberate error to the route handler instead of an
    unhandled `AttributeError`.
    """
    method = getattr(catalog, method_name, None)
    if method is None:
        raise NotImplementedError(
            f"opteryx_catalog.OpteryxCatalog.{method_name} is not available in the "
            "installed opteryx-catalog version - the pin needs bumping once "
            "opteryx-catalog publishes a release containing CAT-2"
        )
    return method(**kwargs)

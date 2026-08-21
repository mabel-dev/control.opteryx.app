"""Workspace catalog-binding endpoints.

`GET/PUT/DELETE /v1/workspaces/{name}/catalog` - which catalog service backs
a workspace, per opteryx-catalog's WORKSPACE_CATALOG_RESOLUTION.md (§6; this
module is its Phase 5). The binding itself lives on the workspace's
`$properties` doc in the `catalogs` Firestore database, written through
`opteryx_catalog.binding`; these routes own the authorization and the
credential encryption that the library deliberately does not.

`POST /v1/workspaces/{name}/catalog/sync` (Phase 6) is the other half: it
re-lists the workspace's external catalog and projects the result into
Firestore as stub dataset documents, so a bound workspace's tables are
visible to listing surfaces (odata.opteryx's service document, and the
Studio's dataset tree through it). Queries and permissions never consult
those stubs - only listing does, so staleness costs visibility and nothing
else.

**Nothing may auto-trigger the sync.** Not on page load, not after a binding
write, not on a listing miss. It re-lists every namespace in a customer's
catalog and their provider may bill them for it, so the only automatic
behaviour permitted anywhere is *stating the age* of the last run (which is
what `listing_synced_at_ms`/`listing_count` on the GET exist for). Code that
sees a stale-looking listing may recommend a refresh; it must not call one.

Tiering follows one rule: the tier is set by whether the request carries a
secret. PUT and DELETE redefine where a workspace's data comes from and PUT
can carry a credential, so both are owner-only. GET and sync carry nothing -
sync's body is empty by design - so both are owner-or-admin, letting an admin
refresh and diagnose a listing without being able to change the binding.

Preconditions on PUT, in order: bearer token; the workspace exists in
governance (`workspaces/{name}`) WITH an owner member - an unowned workspace
is not queryable and cannot be bound (decided; enforcing at bind time is
sufficient because query-time access is already gated by access policies,
which only exist through the owned-workspace genesis flow); the caller is one
of those owners (binding writes can carry credentials and redefine where a
workspace's data comes from - the same trust grant the external-tables plan
put at owner tier); the kind is a KNOWN name. Binding management is API-only
by decision: there is no `ALTER WORKSPACE ... SET CATALOG` SQL verb, because
a binding write can carry a secret and secrets in query text end up wherever
query text goes.

Secret handling: a raw secret exists in memory only between request parsing
and the `encrypt_secret` call - it is never logged (AuditMiddleware logs
method/path/status only; nothing in this module logs any part of the request
body) and never persisted; only the ciphertext reaches the catalog library.
tests/test_workspace_catalog_endpoints.py holds this with a log-capture test.

Follows the same conventions as `workspaces.py`: full paths inline, plain
dict returns, Pydantic models only for request bodies, auth helpers kept
local to the module.
"""

import time
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.core import _get_firestore_client
from app.config_client import get_config
from app.logging_utils import get_logger
from app.workspaces import _catalog_database
from app.workspaces import _workspace_ref

logger = get_logger()

router = APIRouter(tags=["Workspace Catalog"])

# The kind NAMES this deployment accepts. Names only - the mapping from a
# name to connector/catalog classes lives in the worker's own allowlist
# (worker.opteryx/app/catalog_resolver.py), never in a registry value, and
# this copy is deliberately local per this repo's kept-local convention.
# Revisit sharing if kinds multiply beyond a line or two.
KNOWN_CATALOG_KINDS = ("iceberg",)

AUTH_MODES = ("ambient", "stored")

# Full CryptoKey resource name used to wrap stored credentials. Unset means
# this deployment cannot accept `mode: "stored"` bindings at all.
CATALOG_KMS_KEY_CONFIG = "CATALOG_KMS_KEY"


class CatalogAuthRequest(BaseModel):
    mode: str = "ambient"
    # the RAW secret; in memory only until encrypt_secret, never logged or
    # persisted (see module docstring)
    secret: Optional[str] = None
    inject_as: Optional[str] = None


class CatalogBindingRequest(BaseModel):
    kind: str
    config: Dict[str, Any] = {}
    auth: CatalogAuthRequest = CatalogAuthRequest()
    preserve_sql_case: bool = False


# ---------------------------------------------------------------------------
# Lazy library access. control.opteryx's installed opteryx-catalog may
# pre-date the binding module (it ships with the same release train as this
# route); importing lazily keeps app startup working either way, and turns a
# too-old library into a clean 501 instead of an import-time crash. Tests
# monkeypatch these two accessors.
# ---------------------------------------------------------------------------


def _binding_lib():
    try:
        from opteryx_catalog import binding
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="catalog bindings need an opteryx-catalog release that ships "
            "opteryx_catalog.binding",
        ) from exc
    return binding


def _kms_lib():
    try:
        from opteryx_catalog.security import kms
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="stored credentials need opteryx-catalog[kms] installed",
        ) from exc
    return kms


def _stub_lib():
    try:
        from opteryx_catalog import stub_projection
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing the dataset list needs an opteryx-catalog release that "
            "ships opteryx_catalog.stub_projection",
        ) from exc
    return stub_projection


def _iceberg_metastore_class():
    """`IcebergMetastore`, or a 501 saying which deployment piece is missing.

    This is the one place control.opteryx talks to an external catalog, and it
    is why opteryx-iceberg (and pyiceberg through it) is in this service's
    dependency set - a decision recorded in WORKSPACE_CATALOG_RESOLUTION_PLAN.md
    Phase 6. A deployment without it still serves every binding route; only
    the refresh answers 501, in the words the UI renders verbatim.
    """
    try:
        from opteryx_iceberg import IcebergMetastore
    except ImportError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="refreshing the dataset list needs opteryx-iceberg installed here",
        ) from exc
    return IcebergMetastore


# ---------------------------------------------------------------------------
# Local auth helpers (mirrors workspaces.py's private helpers - kept local
# rather than shared to match this repo's per-route-module convention).
# ---------------------------------------------------------------------------


def _get_workspace_or_404(db, name: str) -> dict:
    snap = _workspace_ref(db, name).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")
    return snap.to_dict() or {}


def _owners(ws: dict) -> list:
    return [m.get("identity") for m in (ws.get("members") or []) if m.get("role") == "owner"]


def _require_workspace_has_owner(ws: dict) -> None:
    if not _owners(ws):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="workspace has no owner; an unowned workspace is not queryable and "
            "cannot be bound to a catalog",
        )


def _require_workspace_owner(ws: dict, identity: str) -> None:
    if identity not in _owners(ws):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not an owner of this workspace",
        )


def _require_owner_or_admin(ws: dict, identity: str) -> None:
    allowed = any(
        m.get("identity") == identity and m.get("role") in ("owner", "admin")
        for m in (ws.get("members") or [])
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not an owner or admin of this workspace",
        )


def _catalogs_db():
    db = _get_firestore_client(_catalog_database())
    if db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        )
    return db


# ---------------------------------------------------------------------------
# The external catalog, for the dataset-list refresh only
# ---------------------------------------------------------------------------

# How deep a nested external namespace tree is walked. Iceberg namespaces
# nest arbitrarily; a cycle is impossible but a pathological tree is not, and
# every level costs the customer a round trip against their own catalog.
MAX_NAMESPACE_DEPTH = 6


def _inject(config: dict, dotted_path: str, value: str) -> None:
    """Place a decrypted credential at `dotted_path` inside `config`.

    Mirrors worker.opteryx's `catalog_resolver._inject` - the refresh has to
    reach the same catalog the engine reaches, so it builds the handle the
    same way. A path segment colliding with a non-mapping config value is an
    error rather than a silent overwrite.
    """
    parts = dotted_path.split(".")
    node = config
    for part in parts[:-1]:
        step = node.get(part)
        if step is None:
            step = {}
            node[part] = step
        if not isinstance(step, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="this binding's inject-as path does not name a config mapping",
            )
        node = step
    node[parts[-1]] = value


def _metastore_for(binding, workspace: str):
    """A read-only handle on the workspace's external catalog.

    The name -> code step, kept local to this repo exactly as
    KNOWN_CATALOG_KINDS is; the worker holds its own copy for the query path.
    One entry today - revisit sharing if kinds multiply.
    """
    if binding.kind not in KNOWN_CATALOG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"this deployment cannot refresh the dataset list for a "
            f"{binding.kind!r} catalog",
        )

    config = dict(binding.config)
    if binding.auth_mode == "stored":
        try:
            plaintext = _kms_lib().decrypt_secret(binding.ciphertext, binding.kms_key)
        except HTTPException:
            raise
        except Exception as exc:
            # decrypt_secret's own message is material-free; keep this one the
            # same way. Nothing here logs or returns any part of the secret.
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="the stored credential for this workspace could not be decrypted; "
                "the dataset list is unchanged",
            ) from exc
        _inject(config, binding.inject_as, plaintext.decode("utf-8"))

    return _iceberg_metastore_class()(workspace=workspace, **config)


def _namespaces(metastore) -> list:
    """Every namespace in the external catalog, dotted.

    Tier 1's `Metastore` surface has per-namespace table listing but no
    namespace enumeration (WORKSPACE_CATALOG_RESOLUTION.md §5 flags exactly
    this as its open verification item), so this prefers a `list_collections`
    if the installed opteryx-iceberg has grown one and otherwise walks
    pyiceberg's own `list_namespaces` on the wrapped catalog handle. When the
    method lands upstream this falls to the first branch with no change here.
    """
    lister = getattr(metastore, "list_collections", None)
    if callable(lister):
        return [str(entry) for entry in lister()]

    catalog = getattr(metastore, "_catalog", None)
    if catalog is None:  # pragma: no cover - defensive
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="this deployment's catalog client cannot enumerate namespaces",
        )

    found = []
    frontier = [()]
    for _ in range(MAX_NAMESPACE_DEPTH):
        if not frontier:
            break
        children = []
        for parent in frontier:
            for entry in catalog.list_namespaces(parent):
                namespace = tuple(entry)
                found.append(".".join(namespace))
                children.append(namespace)
        frontier = children
    return found


def _external_listing(metastore) -> list:
    """`[(collection, name), ...]` for every table the external catalog lists.

    `list_datasets` returns fully-qualified dotted identifiers, split here
    left-anchored: `a.b.people` is dataset `b.people` in collection `a`,
    matching how the rest of Opteryx parses a qualified name. An identifier
    with no dot has no collection to sit in and is skipped rather than
    invented into one.
    """
    listing = []
    for namespace in _namespaces(metastore):
        for identifier in metastore.list_datasets(namespace):
            text = str(identifier)
            if "." not in text:
                continue
            collection, name = text.split(".", 1)
            listing.append((collection, name))
    return listing


def _unreachable(exc: Exception) -> HTTPException:
    """The external catalog didn't answer - 504 for a timeout, else 502.

    The wording is load-bearing: the refresh writes nothing until the listing
    is complete, so a caller can be told without hedging that their stored
    dataset list is exactly as it was.
    """
    timed_out = isinstance(exc, TimeoutError) or "timeout" in type(exc).__name__.lower()
    return HTTPException(
        status_code=(status.HTTP_504_GATEWAY_TIMEOUT if timed_out else status.HTTP_502_BAD_GATEWAY),
        detail=(
            "the catalog did not answer in time; the stored dataset list is unchanged"
            if timed_out
            else "the catalog could not be reached; the stored dataset list is unchanged"
        ),
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/v1/workspaces/{name}/catalog")
def get_catalog_binding(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """The workspace's binding, ciphertext redacted; kind "native" if unbound."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_owner_or_admin(ws, identity)

    binding = _binding_lib().read_catalog_binding(_catalogs_db(), name)
    if binding is None:
        return {"workspace": name, "bound": False, "kind": "native"}
    return {
        "workspace": name,
        "bound": True,
        "kind": binding.kind,
        "config": binding.config,
        # ciphertext is NEVER returned - mode and key name only
        "auth": {
            "mode": binding.auth_mode,
            "kms_key": binding.kms_key,
            "inject_as": binding.inject_as,
        },
        "preserve_sql_case": binding.preserve_sql_case,
        "version": binding.version,
        "updated_at_ms": binding.updated_at_ms,
        "updated_by": binding.updated_by,
        # When the dataset list was last projected into Firestore, and how
        # many names it held. Both absent (null) means "never refreshed" -
        # which is a fact a UI must be able to state, because a refresh
        # control with no "last refreshed" beside it gets pressed repeatedly
        # just to find out whether it needed pressing. getattr, not attribute
        # access: an opteryx-catalog old enough to lack these fields should
        # degrade to "never refreshed", not 500 the whole GET.
        "listing_synced_at_ms": getattr(binding, "listing_synced_at_ms", None),
        "listing_count": getattr(binding, "listing_count", None),
    }


@router.put("/v1/workspaces/{name}/catalog")
def put_catalog_binding(
    name: str,
    body: CatalogBindingRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Create or replace the workspace's binding. See the module docstring
    for the precondition order and the secret-handling contract."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_workspace_has_owner(ws)
    _require_workspace_owner(ws, identity)

    if body.kind not in KNOWN_CATALOG_KINDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown catalog kind {body.kind!r}, must be one of "
            f"{sorted(KNOWN_CATALOG_KINDS)}",
        )
    if body.auth.mode not in AUTH_MODES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown auth mode {body.auth.mode!r}, must be one of {sorted(AUTH_MODES)}",
        )

    ciphertext = None
    kms_key = None
    if body.auth.mode == "stored":
        if not body.auth.secret or not body.auth.inject_as:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="auth mode 'stored' requires both `secret` and `inject_as`",
            )
        kms_key = get_config(CATALOG_KMS_KEY_CONFIG)
        if not kms_key:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="stored credentials are not enabled on this deployment "
                f"({CATALOG_KMS_KEY_CONFIG} is not configured)",
            )
        # the one and only handoff of the raw secret; nothing before or after
        # this line stores or logs it
        ciphertext = _kms_lib().encrypt_secret(body.auth.secret, kms_key)
    elif body.auth.secret is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="auth mode 'ambient' must not carry a secret - ambient means the "
            "engine's own identity",
        )

    try:
        version = _binding_lib().write_catalog_binding(
            _catalogs_db(),
            name,
            kind=body.kind,
            config=body.config,
            auth_mode=body.auth.mode,
            ciphertext=ciphertext,
            kms_key=kms_key,
            inject_as=body.auth.inject_as,
            preserve_sql_case=body.preserve_sql_case,
            updated_by=identity,
        )
    except ValueError as exc:
        # InvalidCatalogBinding subclasses ValueError; its messages carry no
        # config values by that module's contract.
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # kind + version only - never config, never anything from `auth`
    logger.audit(
        {
            "event": "workspace.catalog_binding_updated",
            "actor": identity,
            "workspace": name,
            "kind": body.kind,
            "version": version,
        }
    )
    return {"workspace": name, "bound": True, "kind": body.kind, "version": version}


@router.delete("/v1/workspaces/{name}/catalog")
def delete_catalog_binding(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Remove the binding, reverting the workspace to the native catalog."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_workspace_owner(ws, identity)

    try:
        removed = _binding_lib().clear_catalog_binding(_catalogs_db(), name)
    except KeyError as exc:
        # WorkspaceNotFound subclasses KeyError: governance knows the name but
        # the catalogs database has no $properties doc for it.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found in catalog store"
        ) from exc

    if removed:
        logger.audit(
            {
                "event": "workspace.catalog_binding_cleared",
                "actor": identity,
                "workspace": name,
            }
        )
    return {"workspace": name, "bound": False, "kind": "native", "removed": removed}


@router.post("/v1/workspaces/{name}/catalog/sync")
def sync_catalog_dataset_list(
    name: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Re-list the workspace's external catalog into stub dataset documents.

    Owner-or-admin, not owner-only: the request carries nothing, so an admin
    can refresh and diagnose a listing without being able to change where the
    workspace's data comes from. See the module docstring for the tiering rule
    and for why nothing may call this on a user's behalf.

    Order matters. Every external round trip happens before the first write,
    so an unreachable catalog leaves the stored listing exactly as it was and
    the 502/504 can say so without hedging.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    ws = _get_workspace_or_404(_get_firestore_client(), name)
    _require_owner_or_admin(ws, identity)

    catalogs_db = _catalogs_db()
    binding = _binding_lib().read_catalog_binding(catalogs_db, name)
    if binding is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="this workspace's datasets are listed by Opteryx already; there is no "
            "external catalog to refresh from",
        )

    # Resolve the stub writer before the external calls: a deployment that
    # cannot write the projection should say 501 rather than bill the
    # customer's catalog for a listing it will then throw away.
    stub_lib = _stub_lib()

    started = time.perf_counter()
    try:
        listing = _external_listing(_metastore_for(binding, name))
    except HTTPException:
        raise
    except Exception as exc:
        raise _unreachable(exc) from exc

    try:
        result = stub_lib.sync_stub_datasets(catalogs_db, name, listing)
    except KeyError as exc:
        # WorkspaceNotFound subclasses KeyError: governance knows the name but
        # the catalogs database has no $properties doc for it.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found in catalog store"
        ) from exc
    except ValueError as exc:
        # InvalidCatalogBinding subclasses ValueError; a malformed listing
        # raises plain ValueError. Neither message carries config values.
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    duration_ms = int((time.perf_counter() - started) * 1000)

    # Counts only - never a dataset name, never anything from the binding's
    # config or auth.
    logger.audit(
        {
            "event": "workspace.catalog_dataset_list_synced",
            "actor": identity,
            "workspace": name,
            "added": result.added,
            "removed": result.removed,
            "total": result.total,
            "duration_ms": duration_ms,
        }
    )
    return {
        "workspace": name,
        "added": result.added,
        "removed": result.removed,
        "total": result.total,
        "synced_at_ms": result.synced_at_ms,
        "duration_ms": duration_ms,
    }

"""Workspace catalog-binding endpoints.

`GET/PUT/DELETE /v1/workspaces/{name}/catalog` - which catalog service backs
a workspace, per opteryx-catalog's WORKSPACE_CATALOG_RESOLUTION.md (§6; this
module is its Phase 5). The binding itself lives on the workspace's
`$properties` doc in the `catalogs` Firestore database, written through
`opteryx_catalog.binding`; these routes own the authorization and the
credential encryption that the library deliberately does not.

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

router = APIRouter()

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

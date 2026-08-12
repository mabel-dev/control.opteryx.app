"""Workspace endpoints - BILL-5 (create + manage-listing) and BILL-6
(lifecycle: delete, restore).

`PUT /v1/workspaces/{name}`, `GET /v1/accounts/{id}/workspaces`,
`DELETE /v1/workspaces/{name}`, `POST /v1/workspaces/{name}/restore` - per
docs/design/api-v2.md's Workspaces table and Data model section, and
docs/design/implementation-tickets.md's BILL-5/BILL-6 entries.

The lock (delete-protection) has no endpoint here: it is set and cleared
through SQL against the workspace itself -
`ALTER WORKSPACE <name> SET delete_protection TO OFF` - not over this API.
This service only *reads* that state, to refuse a delete while it's held.

Two Firestore-adjacent stores are involved, on purpose (see api-v2.md's
"Soft-delete visibility" section):
  - This service's own `(default)` database, `workspaces/{name}` doc:
    `billing_account`, `members` - see `app/workspaces.py`.
  - The `catalogs` Firestore database, read via an `opteryx_catalog.
    OpteryxCatalog` handle's `$properties` doc: `locked-by`/`locked-at-ms`/
    `deleted-at-ms`/`deleted-by`. This service authors the *delete/restore*
    half of that lifecycle state by calling the catalog library's methods,
    but does not keep its own copy of it, and never writes the lock.

Authorization for every route here is decided in this module, not pushed
into `opteryx_catalog` - per api-v2.md, billing.opteryx is "the unit doing
the work" for workspace operations, and the library's lifecycle methods
deliberately don't enforce identity rules themselves.

Follows the same conventions as `app/routes/v1/accounts.py`/`members.py`:
`Depends(require_bearer_token)` for auth, plain dict returns, Pydantic
models only for request bodies, `_get_firestore_client()` called directly
inside handlers so tests can monkeypatch it.
"""

from typing import Any
from typing import Dict
from typing import List

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Response
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.core import _get_firestore_client
from app.logging_utils import get_logger
from app.models.policy import GenesisGrant
from app.models.policy import GenesisGrantRequest
from app.routes.v1.access import _check_workspace_access
from app.routes.v1.access import create_genesis_policies
from app.workspaces import DELETION_PROTECTION_PROPERTY
from app.workspaces import EGRESS_PROTECTION_PROPERTY
from app.workspaces import WorkspaceDeleted
from app.workspaces import _workspace_ref
from app.workspaces import _workspaces_collection
from app.workspaces import build_catalog
from app.workspaces import call_lifecycle_method
from app.workspaces import get_workspace_properties
from app.workspaces import guard_is_on
from app.workspaces import new_workspace_doc

logger = get_logger()

router = APIRouter()

VALID_WORKSPACE_ROLES = {"owner", "admin", "writer", "reader"}

class WorkspaceMemberGrant(BaseModel):
    identity: str
    role: str


class WorkspaceCreateRequest(BaseModel):
    billing_account: str
    members: List[WorkspaceMemberGrant]


# --------------------------------------------------------------------------
# Local auth helpers (mirrors app/routes/v1/accounts.py's/members.py's
# private helpers of the same name/shape - kept local rather than shared to
# match this repo's existing per-route-module convention).
# --------------------------------------------------------------------------


def _require_billing_admin(db, account_id: str, identity: str) -> None:
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active" or data.get("role") != "billing_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not a billing_admin of this account",
        )


def _require_active_account_member(db, account_id: str, identity: str) -> None:
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")


def _require_workspace_owner(ws: dict, identity: str) -> None:
    members = ws.get("members") or []
    is_owner = any(m.get("identity") == identity and m.get("role") == "owner" for m in members)
    if not is_owner:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not an owner of this workspace",
        )


def _workspace_out(name: str, data: dict) -> dict:
    out = dict(data)
    out["name"] = name
    return out


def _get_workspace_or_404(db, name: str) -> dict:
    snap = _workspace_ref(db, name).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")
    return snap.to_dict() or {}


def _get_catalog_or_404(name: str, include_deleted: bool = False):
    """Construct an `OpteryxCatalog` handle, translating `WorkspaceDeleted`
    into the same 404 every other surface uses for a soft-deleted workspace
    (api-v2.md: invisible everywhere except the owner-only manage-listing),
    and any other construction failure (e.g. Firestore unreachable) into a
    504, matching policy.opteryx's convention for a dependent-service outage.
    """
    try:
        return build_catalog(name, include_deleted=include_deleted)
    except WorkspaceDeleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found") from None
    except Exception as exc:
        logger.error(f"failed to construct catalog handle for workspace {name!r}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        ) from exc


def _call_lifecycle_or_501(catalog, method_name: str, **kwargs):
    try:
        return call_lifecycle_method(catalog, method_name, **kwargs)
    except NotImplementedError as exc:
        raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail=str(exc)) from exc


def _bootstrap_genesis_policies(
    workspace: str, members: List[WorkspaceMemberGrant], claims: Dict[str, Any]
) -> None:
    """Create the workspace's initial access policies.

    This was an HTTP POST to policy.opteryx's
    `/v1/access/workspace/{workspace}/genesis` forwarding the caller's raw JWT.
    Both sides now live in this service, so the route function is called
    directly: no network hop, no 502-on-unreachable branch, and no need to
    forward a bearer token to re-derive an identity we already hold.

    `create_genesis_policies` still does its own `_check_age_gate(claims)` and
    `extract_identity_and_scopes_from_claims(claims)`, so passing the caller's
    claims through preserves exactly the authorization and audit attribution
    the forwarded-JWT arrangement produced - a caller who has not cleared the
    billing-account age gate still cannot bootstrap a workspace's owner grants.

    Raises the HTTPException `create_genesis_policies` raises, unchanged. In
    particular a 409 ("workspace already has access policies") still signals
    that an earlier attempt's genesis call already succeeded, which
    `create_workspace` treats as an idempotent retry.
    """
    create_genesis_policies(
        workspace=workspace,
        request=GenesisGrantRequest(
            grants=[GenesisGrant(identity=m.identity, role=m.role) for m in members]
        ),
        claims=claims,
    )


# --------------------------------------------------------------------------
# BILL-5: create + manage-listing
# --------------------------------------------------------------------------


@router.put("/v1/workspaces/{name}")
def create_workspace(
    name: str,
    body: WorkspaceCreateRequest,
    response: Response,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Idempotent create. Caller must be an active `billing_admin` on
    `body.billing_account`.

    Bootstraps the workspace's access policies for the explicit member list,
    then writes `workspaces/{name}` (billing_account + members). The grants go
    first deliberately: a failure between the two leaves grants for a workspace
    that does not exist, which confers nothing, rather than a workspace with no
    owner.

    Idempotency: if `workspaces/{name}` already exists with the *same*
    `billing_account`/`members` as requested, this is treated as a retry -
    the genesis bootstrap is re-attempted, and its 409 in that case just means
    the earlier attempt already succeeded, so that's treated as success too -
    and the existing doc is returned rather than erroring. If the doc exists
    with *different* `billing_account`/`members`, that's a real name conflict:
    409, no bootstrap attempted.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    if not body.members:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="members must include at least one {identity, role} grant",
        )
    for grant in body.members:
        if grant.role not in VALID_WORKSPACE_ROLES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"invalid role {grant.role!r}, must be one of {sorted(VALID_WORKSPACE_ROLES)}",
            )
    # There was a guard here rejecting a request with no `Authorization` header,
    # because the raw token had to be forwarded to policy.opteryx and calling it
    # unauthenticated would have failed confusingly. The genesis bootstrap is
    # in-process now and takes `claims` directly, so there is no token to
    # forward and nothing left to guard: `require_bearer_token` has already
    # established the caller's identity by this point.

    db = _get_firestore_client()
    account_snap = _account_ref(db, body.billing_account).get()
    if not account_snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="billing account not found")
    _require_billing_admin(db, body.billing_account, identity)

    ws_ref = _workspace_ref(db, name)
    existing_snap = ws_ref.get()
    existing = existing_snap.to_dict() if existing_snap.exists else None

    requested_norm = sorted((m.identity, m.role) for m in body.members)
    if existing is not None:
        existing_norm = sorted((m.get("identity"), m.get("role")) for m in existing.get("members", []))
        same = existing.get("billing_account") == body.billing_account and existing_norm == requested_norm
        if not same:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="workspace already exists with a different billing_account/members",
            )

    try:
        _bootstrap_genesis_policies(name, body.members, claims)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_409_CONFLICT:
            if existing is None:
                # The workspace already has access policies, but there is no
                # `workspaces/{name}` record of us ever creating it - a genuine
                # name conflict, not a retry we can recognize as our own, so
                # this is not swallowed as idempotent-success.
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="workspace name already has access policies",
                ) from exc
            response.status_code = status.HTTP_200_OK
            return _workspace_out(name, existing)

        # Every other failure propagates with its own status and detail. When
        # this was an HTTP call the 4xx/5xx split had to be reconstructed from
        # a response object - a 4xx meaning "policy.opteryx rejected this
        # request" (e.g. the age gate) versus a 5xx meaning "policy.opteryx is
        # broken", with anything unrecognized flattened to 502. In-process the
        # distinction is carried by the exception itself, so there is nothing
        # left to reconstruct and no 502 case: an unreachable dependency is no
        # longer a thing that can happen here.
        logger.error(f"create_workspace: genesis policy bootstrap failed: {exc.detail}")
        raise

    if existing is not None:
        response.status_code = status.HTTP_200_OK
        return _workspace_out(name, existing)

    doc = new_workspace_doc(
        billing_account=body.billing_account,
        members=[{"identity": m.identity, "role": m.role} for m in body.members],
    )
    ws_ref.set(doc)
    response.status_code = status.HTTP_201_CREATED
    return _workspace_out(name, doc)


@router.get("/v1/accounts/{account_id}/workspaces", status_code=status.HTTP_200_OK)
def list_account_workspaces(
    account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> List[dict]:
    """Manage-workspaces listing. Caller must be an active member of the
    account (any role).

    A genuine two-database read per workspace (api-v2.md): this service's
    own `workspaces/{name}` doc for `billing_account`/`members`, plus the
    `catalogs` database's `$properties` doc (via an `OpteryxCatalog` handle)
    for lock/delete state. Active (non-deleted) workspaces are visible to
    any account member; a soft-deleted-but-still-in-grace-period workspace
    is included only for callers who are an `owner` in that specific
    workspace's own `members` list.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client()
    account_snap = _account_ref(db, account_id).get()
    if not account_snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="billing account not found")
    _require_active_account_member(db, account_id, identity)

    results: List[dict] = []
    query = _workspaces_collection(db).where("billing_account", "==", account_id)
    for snap in query.stream():
        name = snap.id
        data = snap.to_dict() or {}
        members = data.get("members") or []
        is_owner = any(m.get("identity") == identity and m.get("role") == "owner" for m in members)

        try:
            catalog = build_catalog(name, include_deleted=True)
            props = get_workspace_properties(catalog)
        # The blind catch is deliberate: one unreadable workspace must not fail
        # the whole listing. ruff exempts a blind `except` whose body calls
        # `logging.exception()`, which this now does directly - the `noqa` that
        # used to be needed here, when the call went through `log_exception` to
        # route around orso's GoogleLogger, is gone with it.
        except Exception:
            logger.exception(
                f"list_account_workspaces: failed to read catalog properties for {name!r}; "
                "skipping this row rather than failing the whole listing"
            )
            continue

        deleted_at = props.get("deleted-at-ms")
        if deleted_at is not None and not is_owner:
            continue  # soft-deleted: only visible to this workspace's owners

        out = _workspace_out(name, data)
        out["deleted_at_ms"] = deleted_at
        out["deleted_by"] = props.get("deleted-by")
        out["locked_by"] = props.get("locked-by")
        out["locked_at_ms"] = props.get("locked-at-ms")
        # The two guard flags, which `locked_by` above is NOT. `locked-by` is
        # the two-person asset lock; these are the workspace properties set by
        # ALTER WORKSPACE and enforced in opteryx-catalog, and until now this
        # listing reported neither. That left every consumer reading the lock
        # in their place - which is null on almost every workspace - and so
        # showing "unprotected" for workspaces that are protected, the unsafe
        # direction to be wrong in. Resolved to plain booleans by guard_is_on:
        # unset means ON, and that rule belongs on this side of the wire.
        out["deletion_protection"] = guard_is_on(props, DELETION_PROTECTION_PROPERTY)
        out["egress_protection"] = guard_is_on(props, EGRESS_PROTECTION_PROPERTY)
        results.append(out)

    return results


@router.get("/v1/workspaces/{name}/properties", status_code=status.HTTP_200_OK)
def get_workspace_guard_properties(
    name: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """The workspace's guard flags, for ANY workspace the caller owns.

    The account listing above answers the same question, but only for
    workspaces registered with a billing account - it is driven by
    `where("billing_account", "==", ...)`, so a workspace that predates
    billing.opteryx or was created any other way is simply absent from it.
    That left the UI unable to read its own setting back for those, which is
    not a state a protection control can be in: a switch that cannot report
    what it is set to is a switch nobody can trust.

    So this is keyed by workspace and nothing else. Authorization comes from
    the access policies (`_check_workspace_access`, owner/admin on the
    workspace itself), NOT from billing-account membership - the same reason
    the route exists at all, since an unregistered workspace has no billing
    account to be a member of. The catalog handle is built by name, which
    needs no billing row either.

    Returns the same resolved booleans as the listing, so a caller can use
    either source without knowing which one answered.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    catalog_db = _get_firestore_client(database="catalogs")
    if catalog_db is None:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        )
    if not _check_workspace_access(catalog_db, name, identity):
        # 404, not 403: a caller with no grant on this workspace should not
        # learn it exists, which is how every other workspace-scoped route
        # here answers an outsider.
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")

    catalog = _get_catalog_or_404(name, include_deleted=False)
    props = get_workspace_properties(catalog)
    return {
        "name": name,
        "deletion_protection": guard_is_on(props, DELETION_PROTECTION_PROPERTY),
        "egress_protection": guard_is_on(props, EGRESS_PROTECTION_PROPERTY),
    }


# --------------------------------------------------------------------------
# BILL-6: lifecycle - delete, restore
# --------------------------------------------------------------------------


@router.delete("/v1/workspaces/{name}", status_code=status.HTTP_200_OK)
def delete_workspace(name: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Starts the 24h soft-delete. Caller must be an active `billing_admin`
    on the workspace's billing account. 423 if the workspace is currently
    locked.

    Delete authority (billing_admin, here) and lock authority are
    deliberately independent - a workspace owner with no billing-account
    role at all can still block a billing_admin's delete by holding the
    lock, which is cleared only from SQL against the workspace
    (`ALTER WORKSPACE <name> SET delete_protection TO OFF`), never over
    this API. This is intentional, not an oversight worth "fixing" into a
    single permission set: billing_admin controls lifecycle/cost, workspace
    owners control operational safety, and the lock is specifically meant to
    let an owner interpose a deliberate speed bump against a delete
    initiated by someone who may not have day-to-day context on whether the
    workspace is safe to remove - see api-v2.md's lock design ("this is
    mostly about accidental [deletion]... defeating this control is about
    intent").

    NOTE the 423 below tests `locked-by` only. `deletion_protection` - the
    separate guard SQL sets, which defaults to ON - is enforced deeper, by
    `soft_delete_workspace` raising `WorkspaceDeletionProtected`, and that
    is not caught here so it surfaces as a 500 rather than a 423. Worth
    turning into a real 423 alongside this one; not done here because it
    changes the status a live caller sees.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client()
    ws = _get_workspace_or_404(db, name)
    _require_billing_admin(db, ws.get("billing_account"), identity)

    catalog = _get_catalog_or_404(name, include_deleted=False)
    props = get_workspace_properties(catalog)
    if props.get("locked-by") is not None:
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="workspace is locked")

    _call_lifecycle_or_501(catalog, "soft_delete_workspace", author=identity)
    return {"name": name, "deleted": True}


@router.post("/v1/workspaces/{name}/restore", status_code=status.HTTP_200_OK)
def restore_workspace(name: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Within the 24h grace window, un-deletes. Owner only.

    Constructs the catalog handle with `include_deleted=True` - restoring a
    deleted workspace requires reaching it in the first place.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client()
    ws = _get_workspace_or_404(db, name)
    _require_workspace_owner(ws, identity)

    try:
        catalog = build_catalog(name, include_deleted=True)
    except Exception as exc:
        logger.error(f"failed to construct catalog handle for workspace {name!r}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        ) from exc

    props = get_workspace_properties(catalog)
    if props.get("deleted-at-ms") is None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="workspace is not deleted")

    _call_lifecycle_or_501(catalog, "restore_workspace", author=identity)
    return {"name": name, "restored": True}

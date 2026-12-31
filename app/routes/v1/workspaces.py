"""Workspace endpoints - create and the manage-listing.

`PUT /v1/workspaces/{name}`, `GET /v1/accounts/{id}/workspaces`,
`GET /v1/workspaces/{name}/properties`.

Deletion has no endpoint here at all: it is DROP WORKSPACE, a SQL statement
against opteryx-core, authorized by workspace ownership and enforced by the
engine - see `opteryx_catalog.opteryx_catalog.OpteryxCatalog.drop_workspace`.
It is immediate and total (every dataset/view, then the workspace's own
`$properties` doc, gone in one statement) - there is no restore, and
`billing_admin` carries no authority over it. The lock (deletion-protection)
likewise has no endpoint here: it is set and cleared through SQL against the
workspace itself - `ALTER WORKSPACE <name> SET deletion_protection TO OFF` -
not over this API. This service only *reads* that state, for the listing.

Two Firestore-adjacent stores are involved, on purpose:
  - This service's own `(default)` database, `workspaces/{name}` doc:
    `billing_account`, `members` - see `app/workspaces.py`.
  - The `catalogs` Firestore database, read via an `opteryx_catalog.
    OpteryxCatalog` handle's `$properties` doc: `locked-by`/`locked-at-ms`
    and the two protection guards. This service never writes any of it.

The create route additionally *creates* that `$properties` document, which is
what brings the workspace into existence as far as `opteryx_catalog` is
concerned. Only creation writes it; every other route here still just reads.
Together with policy.opteryx's grants that makes three stores a workspace has
to land in, and the order they are written in is load-bearing - see
`create_workspace`.

Follows the same conventions as `app/routes/v1/accounts.py`/`members.py`:
`Depends(require_bearer_token)` for auth, plain dict returns, Pydantic
models only for request bodies, `_get_firestore_client()` called directly
inside handlers so tests can monkeypatch it.
"""

import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Response
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.auth.deps import require_sudo_mode
from app.postgres_flavour import label_for as server_label_for
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import member_is_person
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.models.policy import WILDCARD_PRINCIPAL
from app.models.policy import GenesisGrant
from app.models.policy import GenesisGrantRequest
from app.models.policy import workspace_policy_pattern
from app.routes.v1.access import _check_workspace_access
from app.routes.v1.access import create_genesis_policies
from app.routes.v1.domain_lock import require_assignment_allowed
from app.workspaces import BILLING_ACCOUNT_PROPERTY
from app.workspaces import CATALOG_RESERVED_MARKER
from app.workspaces import DELETION_PROTECTION_PROPERTY
from app.workspaces import EGRESS_PROTECTION_PROPERTY
from app.workspaces import BillingIndexUnavailable
from app.workspaces import CatalogProvisioningFailed
from app.workspaces import _workspace_ref
from app.workspaces import workspaces_billed_to_account
from app.routes.v1.workspace_catalog import NATIVE_BINDING_KIND
from app.routes.v1.workspace_catalog import CatalogBindingRequest
from app.routes.v1.workspace_catalog import clear_catalog_binding_for
from app.routes.v1.workspace_catalog import read_binding_kind
from app.routes.v1.workspace_catalog import validate_and_write_binding
from app.workspaces import build_catalog
from app.workspaces import get_workspace_properties
from app.workspaces import guard_is_on
from app.workspaces import new_workspace_doc
from app.workspaces import provision_catalog_namespace
from app.workspaces import read_catalog_properties
from app.workspaces import release_catalog_namespace
from app.workspaces import stamp_template_properties
from opteryx_access.patterns import normalize

logger = get_logger()

router = APIRouter(tags=["Workspaces"])

VALID_WORKSPACE_ROLES = {"owner", "writer", "reader"}

# Workspace templates, by id, with the versions this service accepts and the
# prefix every workspace made from one must carry and no other may (KAN-100), so
# nobody can take an `optyk_` name for something else. A template is a shape a
# product deploys (Optyk's `assets`/`moves`/`findings` graph): this service
# does not create the tables, the product does, as the user, once the
# workspace exists. What the entry buys is `_age_gate_exemption`: a brand-new
# billing admin may create ONE workspace from a listed template inside the
# `billing_eligible_at` window. A new version is added here (and an old one
# dropped) as a deploy, so a version nobody has reviewed cannot be claimed.
WORKSPACE_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "optyk": {"versions": frozenset({1}), "name_prefix": "optyk_"},
}

AGE_GATE_DETAIL = (
    "billing account membership has not yet reached the minimum age required for this action"
)


# Marker field on a `workspaces/{name}` document that holds the name without
# it being a real workspace. Names are globally unique and claimed first-come
# through `PUT /v1/workspaces/{name}`, and a taken name is not cleanly
# recoverable (a half-succeeded genesis can strand one indefinitely; see
# `_bootstrap_genesis_policies`), so anything the platform intends to use
# itself has to be held before a customer takes it.
#
# The reservations are data, not a constant here: seeding a document is the
# same mechanism that makes any other name unavailable, and holding a new name
# is then a write rather than a deploy. See `scripts/reserve_workspace_names.py`
# for the seed set and the rationale for each entry.
RESERVED_MARKER = "reserved"


class WorkspaceMemberGrant(BaseModel):
    identity: str
    role: str


class WorkspaceCreateRequest(BaseModel):
    billing_account: str
    members: List[WorkspaceMemberGrant]
    # Omitted = Opteryx storage. Present = an external catalog, and it MUST be
    # supplied here rather than bound afterwards: where a workspace's tables
    # live is fixed at creation and cannot be changed (WORKSPACE-CATALOG-DESIGN
    # §3), so a second call that could fail on its own would leave a workspace
    # meant to be Iceberg existing as an Opteryx-storage one - repairable only
    # by deleting it. `PUT .../catalog` is settings-only and deliberately
    # refuses to create a binding where none exists, so it cannot rescue that
    # state either.
    #
    # Until this field existed the UI's catalog block was silently dropped as an
    # unknown field: the workspace was created, nothing errored, and it was
    # Opteryx storage.
    catalog: Optional[CatalogBindingRequest] = None
    # A listed template (`WORKSPACE_TEMPLATES`) and its version. Both or
    # neither. Recorded on the workspace; inside the age gate it is also what
    # can let the create through (see `_age_gate_exemption`).
    template: Optional[str] = None
    template_version: Optional[int] = None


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
    if not data or data.get("status") != "active" or not member_is_person(data):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")


def _workspace_out(name: str, data: dict) -> dict:
    out = dict(data)
    out["name"] = name
    return out


def _get_workspace_or_404(db, name: str) -> dict:
    """A reserved name reads as absent everywhere except the create route, which
    needs to tell a claimant why it was refused. A reservation is a held name,
    not a workspace: it has no billing account or members, so every route
    reached through here would otherwise be resolving authority against nothing
    (`_require_billing_admin(db, None, ...)` in particular).
    """
    snap = _workspace_ref(db, name).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")
    data = snap.to_dict() or {}
    if data.get(RESERVED_MARKER):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="workspace not found")
    return data


def _get_catalog_or_404(name: str, include_deleted: bool = False):
    """Construct an `OpteryxCatalog` handle, translating any construction
    failure - `WorkspaceNotFound` included - into a 504, matching
    policy.opteryx's convention for a dependent-service outage. The name is
    now a slight misnomer: it used to also translate `WorkspaceDeleted` into
    a 404 for a soft-deleted workspace, a case that no longer exists (DROP
    WORKSPACE deletes the `$properties` doc outright rather than flagging
    it, so a dropped workspace surfaces as `WorkspaceNotFound` like any
    other absent one - through the same generic branch below, not a 404).
    """
    try:
        return build_catalog(name, include_deleted=include_deleted)
    except Exception as exc:
        logger.error(f"failed to construct catalog handle for workspace {name!r}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        ) from exc


def _rollback_partial_create(
    db, name: str, drop_billing_doc: bool, drop_namespace: bool, drop_catalog: bool = False
) -> None:
    """Undo this request's own writes after policy.opteryx has definitively
    refused the genesis call, restoring the name to how this request found it.

    Only ever asked to drop what this request created - the caller passes
    `drop_billing_doc`/`drop_namespace` from the state it observed *before*
    writing - so this cannot remove a document that predates the request.

    This is the compensation the ordering was chosen to make possible: both
    writes it undoes are local documents in stores this service owns, which is
    why they run before the irreversible genesis call rather than after.

    Deliberately NOT called when genesis fails in a way that leaves the outcome
    unknown (a 5xx, a timeout, an unreachable service). A lost response to a
    *successful* genesis can strand a name permanently, and rolling back there
    would delete the only record able to recognize the retry - reinstating the
    bug. Uncertainty keeps the record; a definitive refusal releases the name.

    Best-effort: a failure here is logged, not raised. The caller is already
    returning an error, and the state left behind is visible in the account
    listing and deletable, unlike what it replaced.
    """
    # The binding first: it is a FIELD on the namespace's $properties doc, so
    # dropping the namespace below takes it with it - but only when this request
    # created the namespace. A binding written onto a namespace that predates
    # the request has to come off on its own, or the workspace is left bound to
    # a catalog the caller was just told they could not have.
    if drop_catalog:
        try:
            clear_catalog_binding_for(name)
        except Exception:
            logger.exception(f"create_workspace: could not roll back catalog binding for {name}")
    if drop_billing_doc:
        try:
            _workspace_ref(db, name).delete()
        except Exception:
            logger.exception(f"create_workspace: could not roll back workspaces/{name}")
    if drop_namespace:
        try:
            release_catalog_namespace(name)
        except Exception:
            logger.exception(
                f"create_workspace: could not roll back catalog namespace for {name!r}"
            )


def _validate_template(name: str, body: "WorkspaceCreateRequest") -> None:
    """400 unless `name` carries a listed template's prefix exactly when
    `template`/`template_version` name that template."""
    if body.template is None and body.template_version is None:
        for template, entry in WORKSPACE_TEMPLATES.items():
            if name.startswith(entry["name_prefix"]):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"names starting {entry['name_prefix']} are kept for workspaces "
                    f"made from template {template!r}",
                )
        return
    if body.template is None or body.template_version is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="template and template_version must be given together",
        )
    entry = WORKSPACE_TEMPLATES.get(body.template)
    if entry is None or body.template_version not in entry["versions"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unknown workspace template {body.template!r} version {body.template_version!r}",
        )
    prefix = entry["name_prefix"]
    if not name.startswith(prefix) or len(name) == len(prefix):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"a workspace made from template {body.template!r} must be named {prefix}<something>",
        )


def _age_gate_exemption(
    name: str, body: "WorkspaceCreateRequest", identity: str, claims: Dict[str, Any]
) -> bool:
    """Decide the billing-account age gate up front, before anything is written.

    Returns False when the caller is not inside the gate (no membership, or
    `billing_eligible_at` has passed): the create goes ahead as it always has.

    Inside the gate, the create is refused with the gate's own 400 UNLESS it is
    the narrow case Optyk's sign-up needs, a first workspace from a listed
    template, which must meet every one of:

      1. `template`/`template_version` name a listed version and the name has
         its prefix (`_validate_template`, already run by the caller);
      2. the billing account bills no other workspace (this same name, from an
         earlier half-finished attempt, does not count) - one per account, not
         one per call;
      3. the caller is the only member, as `owner` - nobody else is let in at
         creation;
      4. no external catalog binding - Opteryx storage only.

    Exempted, it returns True. A template workspace is the caller signing up
    for another service (Optyk), so the gate's holds don't apply to it: no grant
    hold is stamped, and its owner may GRANT (to its automation service account,
    say) from minute 0. The rest of the gate's protection is unchanged: every
    other workspace this account tries to create in the window is still
    refused, and the allowance (5 GB/day, blocked without a card) is the same.

    The gate is checked here rather than only in genesis so a refusal writes
    nothing. Genesis still checks it too, for any caller but this route.
    """
    eligible_at = claims.get("billing_eligible_at")
    if eligible_at is None or int(time.time() * 1000) >= eligible_at:
        return False

    refused = HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=AGE_GATE_DETAIL)
    if body.template is None:
        raise refused
    if body.catalog is not None:
        raise refused
    if len(body.members) != 1 or body.members[0].role != "owner" or normalize(
        body.members[0].identity
    ) != normalize(identity):
        raise refused
    try:
        billed = workspaces_billed_to_account(body.billing_account, limit=2)
    except BillingIndexUnavailable as exc:
        logger.error(f"create_workspace: age-gate exemption check could not read the billing index: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: billing index",
        ) from exc
    if any(other != name for other in billed):
        raise refused

    logger.audit(
        {
            "event": "age_gate_exempted",
            "workspace": name,
            "billing_account": body.billing_account,
            "identity": identity,
            "template": body.template,
            "template_version": body.template_version,
            "billing_eligible_at": eligible_at,
        }
    )
    return True


def _bootstrap_genesis_policies(
    workspace: str,
    members: List[WorkspaceMemberGrant],
    claims: Dict[str, Any],
    age_gate_exempt: bool = False,
    maintenance: bool = False,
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
        age_gate_exempt=age_gate_exempt,
        maintenance=maintenance,
    )


def _require_grantees_unlocked(
    accounts_db, billing_account: str, members: List[WorkspaceMemberGrant], actor: str
) -> None:
    """Refuse genesis grants to an identity locked to another organisation.

    A grantee who is already an active member of `billing_account` is not a
    new assignment - they are in this organisation, and whatever let them in
    was checked (or grandfathered) then - so only outsiders are asked. The
    wildcard names nobody in particular and is not asked either.
    """
    for grant in members:
        if grant.identity == WILDCARD_PRINCIPAL:
            continue
        member = _member_ref(accounts_db, billing_account, grant.identity).get()
        if member.exists and (member.to_dict() or {}).get("status") == "active":
            continue
        require_assignment_allowed(
            accounts_db,
            identity=grant.identity,
            target_account_id=billing_account,
            actor=actor,
            about_someone_else=True,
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

    A workspace exists in THREE places, and all three are written here, in a
    deliberate order:

      1. `catalogs/{name}/$properties` - the catalog namespace, stamped with
         `billing-account-id`. This is what `opteryx_catalog` means by a
         workspace; without it every `CREATE TABLE` in the workspace fails
         with `WorkspaceNotFound` no matter what the other two say.
      2. `workspaces/{name}` in this service's own database - billing_account
         and members.
      3. The genesis access grants, bootstrapped in-process via
         `_bootstrap_genesis_policies` (this was an HTTP call to
         policy.opteryx before that service merged into this one).

    ORDERING. (3) is a one-way door: this service cannot revoke a grant it
    caused, genesis refuses a self-revoke, and it answers 409 for the rest of
    time once any policy exists on the name. (1) and (2) are local documents
    this service can re-read and overwrite. So both reversible writes run
    first and the irreversible one runs last, and a failure anywhere leaves a
    state a retry can recognize and finish.

    (1) comes first because it is also the claim record. It is the one document
    that says *which billing account holds this name*, it is where
    `scripts/reserve_workspace_names.py` records a hold, and it is durable
    before either of the other writes - so a retry after a crash at any point
    can tell "my own half-finished attempt" from "someone else's name", which
    is exactly what the code could not do before (a genesis timeout
    stranded a workspace name permanently, because nothing durable recorded the
    claim until after genesis had already committed).

    Failure modes, all recoverable by re-issuing the same PUT:
      - (1) fails: 504, nothing else written, name still free.
      - (2) fails: the namespace is claimed by this billing account and no
        grants exist. A retry adopts it; another account's PUT is refused.
      - (3) fails: the workspace is visible in the account listing and can be
        deleted, and a retry re-attempts genesis - a 409 then means the
        earlier attempt's grants already landed, which is success. This is the
        trade being made: a workspace briefly without grants, rather
        than a name permanently without recourse. It carries no charge
        (billing is metered off usage events, and an empty workspace produces
        none).

    Idempotency: if `workspaces/{name}` already exists with the *same*
    `billing_account`/`members` as requested, this is treated as a retry and
    the existing doc is returned rather than erroring. If the doc exists with
    *different* `billing_account`/`members`, that's a real name conflict: 409,
    no genesis bootstrap attempted.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    # Genesis (write 3) refuses a name opteryx-access will not file policies
    # under. Asked first, before anything is read or written, because by the
    # time genesis says no, writes 1 and 2 have already landed. The rule also
    # refuses uppercase: Firestore document IDs are case-sensitive, so
    # `Platform` and `platform` are different names, and a reservation on one
    # would not hold the other.
    try:
        workspace_policy_pattern(name)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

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

    accounts_db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account_snap = _account_ref(accounts_db, body.billing_account).get()
    if not account_snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="billing account not found"
        )
    _require_billing_admin(accounts_db, body.billing_account, identity)

    # Template, then the age gate, both before any read of the name or any
    # write: a caller told "not yet" is left with nothing to roll back.
    _validate_template(name, body)
    age_gate_exempt = _age_gate_exemption(name, body, identity, claims)

    # `workspaces/{name}` is this service's own record (see the docstring
    # above) and lives in the platform database, not the clients one that
    # holds billing_accounts - the rollback helper below only ever touches
    # this same collection, so `db` covers it too.
    db = _get_firestore_client(database=get_config("PLATFORM_FIRESTORE_DATABASE", "(default)"))
    ws_ref = _workspace_ref(db, name)
    existing_snap = ws_ref.get()
    existing = existing_snap.to_dict() if existing_snap.exists else None

    # Checked before the idempotency comparison below, not folded into it: a
    # reserved document must never be adoptable by a caller who happens to
    # request the same billing_account/members it was seeded with. Also before
    # the genesis call, so a refused claim leaves no grants in policy.opteryx.
    if existing is not None and existing.get(RESERVED_MARKER):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="workspace name is reserved by the platform",
        )

    # The same three questions again, against the store that actually answers
    # them. `scripts/reserve_workspace_names.py` writes its holds to
    # `catalogs/{name}/$properties`, NOT to a `workspaces/{name}` document, so
    # the check above sees none of them - every reserved name was claimable.
    # Keeping both is not redundancy for its own sake: `RESERVED_MARKER` on a
    # billing document is a shape this service defines and the tests seed, and
    # dropping it would silently widen what a future seeder has to know.
    props_before = read_catalog_properties(name)
    if props_before is not None:
        if props_before.get(CATALOG_RESERVED_MARKER):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="workspace name is reserved by the platform",
            )
        if props_before.get("deleted-at-ms") is not None:
            # A legacy marker from the soft-delete model DROP WORKSPACE
            # replaced - nothing sets this anymore, but a name that still
            # carries one from before that change is not free: provisioning
            # over it would silently resurrect whatever residual state the
            # old doc is still holding, under a brand-new workspace that
            # never asked for it.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="workspace name still carries state from a previous deletion; contact support",
            )
        claimed_by = props_before.get(BILLING_ACCOUNT_PROPERTY)
        if claimed_by is not None and claimed_by != body.billing_account:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="workspace name is already claimed by another billing account",
            )

    requested_norm = sorted((m.identity, m.role) for m in body.members)
    if existing is not None:
        existing_norm = sorted(
            (m.get("identity"), m.get("role")) for m in existing.get("members", [])
        )
        same = (
            existing.get("billing_account") == body.billing_account
            and existing_norm == requested_norm
        )
        if not same:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="workspace already exists with a different billing_account/members",
            )

    # Did this billing account already hold the name before this request did
    # anything? Only an earlier PUT from this same account can have stamped
    # `billing-account-id`, so this is a durable "my own half-finished attempt"
    # signal - available even when the billing document below never got
    # written, which is precisely the case the old code could not recover.
    held_claim = props_before is not None and (
        props_before.get(BILLING_ACCOUNT_PROPERTY) == body.billing_account
    )

    # The domain lock on the genesis grantees (domain-locking.md §1.1(e), §6.5),
    # before any write. Here and not inside `create_genesis_policies`: that
    # function's 409 already means "an earlier attempt made these grants",
    # which the genesis call below reads as an idempotent retry - a lock
    # refusal raised there would be mistaken for success. And here nothing has
    # been written yet, so a refusal leaves nothing to roll back.
    _require_grantees_unlocked(accounts_db, body.billing_account, body.members, identity)

    # A template workspace is the caller signing up for another service, which has
    # no sudo prompt of its own.
    if body.template is None:
        require_sudo_mode(claims, "CREATE_WORKSPACE")

    # ----- Write 1 of 3: the catalog namespace, and the claim on the name ----
    # Nothing else has been written yet, so every failure here leaves the name
    # exactly as it was found.
    try:
        provision_catalog_namespace(name, body.billing_account, identity)
    except CatalogProvisioningFailed as exc:
        logger.error(f"create_workspace: could not provision catalog namespace for {name!r}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        ) from exc
    except Exception as exc:
        logger.exception(f"create_workspace: failed to provision catalog namespace for {name!r}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: catalog store",
        ) from exc

    # ----- Write 1b: the template -------------------------------------------
    # Inside the compensatable window (rollback deletes `$properties` whole).
    if body.template is not None:
        try:
            stamp_template_properties(name, body.template, body.template_version)
        except Exception as exc:
            logger.exception(f"create_workspace: could not stamp template on {name!r}")
            _rollback_partial_create(db, name, False, props_before is None)
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail="dependent service unavailable: catalog store",
            ) from exc

    # ----- Write 2 of 3: this service's own record --------------------------
    # DUAL-WRITE, scheduled for deletion. Nothing in this service reads this
    # document any more - who pays lives on the namespace, written by write 1
    # in one batch with the billing index (see app/workspaces.py). It is still
    # written so the old readers can be put back if the index proves wrong,
    # and it goes in step 6 of docs/design/workspace-billing-on-the-namespace.md
    # once xb500's attribution sweep has agreed with the index for a billing
    # period. Until then the ordering rationale below still holds for it.
    #
    # Before genesis, not after: a genesis failure then leaves a billing
    # document with no grants, which the idempotent path above recovers, instead
    # of grants with no billing document, which nothing could.
    if existing is None:
        doc = new_workspace_doc(
            billing_account=body.billing_account,
            members=[{"identity": m.identity, "role": m.role} for m in body.members],
        )
        ws_ref.set(doc)
    else:
        doc = existing

    # What this request wrote, and may therefore take back. Derived from state
    # read before the writes above, so it describes this request's own
    # footprint and nothing that predates it.
    wrote_billing_doc = existing is None
    wrote_namespace = props_before is None

    # ----- Write 2b of 3: the catalog binding -------------------------------
    # Here, and not in a follow-up call, because the workspace's catalog type is
    # fixed for its lifetime: a separate request that could fail on its own
    # leaves a workspace meant to be Iceberg existing as an Opteryx-storage one,
    # and `PUT .../catalog` is settings-only and cannot repair it.
    #
    # After the billing document so a failure here leaves a recoverable record,
    # and BEFORE genesis so it is still inside the compensatable window - the
    # same reasoning that put writes 1 and 2 ahead of the irreversible call.
    wrote_catalog = False
    if body.catalog is not None:
        bound_kind = read_binding_kind(name)
        if bound_kind is not None and bound_kind != body.catalog.kind:
            # A retry that changed its mind, not a retry. Refused rather than
            # overwritten: the type cannot change, so honouring this would
            # silently produce a workspace whose stored type disagrees with what
            # its data was written under.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="catalog_type_is_fixed",
            )
        if bound_kind is None:
            try:
                validate_and_write_binding(name, body.catalog, identity)
                wrote_catalog = True
            except HTTPException:
                # Roll back this request's own writes before re-raising, so a
                # rejected binding does not leave a half-made workspace behind.
                # A caller told "no" must not be left holding one.
                _rollback_partial_create(db, name, wrote_billing_doc, wrote_namespace)
                raise

    # ----- Write 3 of 3: the grants (irreversible) --------------------------
    try:
        _bootstrap_genesis_policies(
            name,
            body.members,
            claims,
            age_gate_exempt=age_gate_exempt,
            # On by default, for Opteryx storage only: tables in an external
            # catalog are never rewritten, so there is nothing to maintain.
            maintenance=body.catalog is None or body.catalog.kind == NATIVE_BINDING_KIND,
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_409_CONFLICT:
            if existing is None and not held_claim:
                # The workspace already has access policies, but nothing
                # records this account ever claiming it - neither a billing
                # document nor a `billing-account-id` on the namespace. A
                # genuine conflict, not a retry we can recognize as our own,
                # so this is not swallowed as idempotent-success.
                #
                # The claim this request stamped is therefore on a name that is
                # not ours, and has to come back off: leaving it would have the
                # billing record and the access grants each naming a different
                # owner, and would make `reserve_workspace_names.py` report the
                # name as belonging to this account.
                _rollback_partial_create(db, name, wrote_billing_doc, wrote_namespace, wrote_catalog)
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="workspace name already has access policies",
                ) from exc
            # The grants were already there from the earlier attempt; the other
            # two writes have just been (re-)made. The workspace is complete.
            response.status_code = (
                status.HTTP_200_OK if existing is not None else status.HTTP_201_CREATED
            )
            return _workspace_out(name, doc)

        # Every other failure propagates with its own status and detail. When
        # this was an HTTP call the 4xx/5xx split had to be reconstructed from
        # a response object - a 4xx meaning "policy.opteryx rejected this
        # request" (e.g. the age gate) versus a 5xx meaning "policy.opteryx is
        # broken", with anything unrecognized flattened to 502. In-process the
        # distinction is carried by the exception itself, so there is nothing
        # left to reconstruct and no 502 case: an unreachable dependency is no
        # longer a thing that can happen here.
        logger.error(
            f"create_workspace: genesis policy bootstrap failed: {exc.detail}; "
            f"workspace {name!r} is provisioned and recorded but has no grants - "
            "re-issuing the same PUT will complete it"
        )
        if 400 <= exc.status_code < 500:
            # Rolled back, unlike the 5xx below. Genesis validates every grant
            # before writing any of them, so a 4xx is a refusal that wrote
            # nothing, and the caller who is told "not yet" should not be left
            # holding a grantless workspace attached to their account until
            # they think to retry.
            _rollback_partial_create(db, name, wrote_billing_doc, wrote_namespace, wrote_catalog)
        # A 5xx is NOT rolled back: `create_genesis_policies` raises 504 on a
        # Firestore failure, which leaves it unknown whether the grants landed,
        # and the record is what lets a retry find out. See
        # `_rollback_partial_create`.
        raise

    # All three writes landed. `doc` was written above, before genesis.
    response.status_code = status.HTTP_200_OK if existing is not None else status.HTTP_201_CREATED
    return _workspace_out(name, doc)


def _catalog_summary(props: dict) -> dict:
    """`{bound, kind}` for one workspace's `$properties` doc.

    Always an object, never omitted and never null: a consumer distinguishes
    "this deployment does not report the field" from "this workspace is on
    Opteryx storage" by the field's PRESENCE, and an unbound workspace that
    reported nothing would read as the former. An unbound workspace is
    `{"bound": false, "kind": "native"}` - the same shape
    `GET /v1/workspaces/{name}/catalog` returns for it.

    For a bound workspace it also carries `auth_mode` (which identity reads
    the catalog - the thing an operator scans for) and `version` (the binding
    generation, so a client can tell a rebind from a no-op without a second
    call).

    Names and modes only. The block's `config`, its `ciphertext` and its
    `inject_as` are not in a listing at any tier, and `kms_key` is left out
    too - not because it is secret (the per-workspace GET returns it) but
    because a key resource name is noise on a scan surface.
    """
    block = props.get("catalog") or {}
    if not block:
        return {"bound": False, "kind": "native"}
    auth = block.get("auth") or {}
    return {
        "bound": True,
        "kind": block.get("kind") or "native",
        "auth_mode": auth.get("mode") or "ambient",
        "version": block.get("version"),
        # When this workspace's dataset list was last projected into
        # Firestore, and how big it was. Here because a bound workspace whose
        # listing is EMPTY looks identical to one that has no tables, and the
        # only honest thing to say in that case is how old the list is - which
        # a dataset browser cannot say without carrying it. Both null means
        # never refreshed. Free, like the rest of this object.
        "listing_synced_at_ms": block.get("listing-synced-at-ms"),
        "listing_count": block.get("listing-count"),
        # What actually answered, last time anything connected. `kind` names
        # the CONNECTOR, and several engines speak the PostgreSQL wire protocol
        # well enough to be bound as `postgres` - so a scan surface that showed
        # only the kind would mark a CockroachDB workspace as PostgreSQL, on
        # every row, forever. Null until someone connects. A name, like the
        # rest of this object.
        "server_flavour": block.get("server-flavour"),
        # The product's own spelling of that name, resolved here so no client
        # has to carry a table of them. This module owns the only copy; a
        # frontend that built its own would be the one to rot.
        "server_label": server_label_for(block.get("server-flavour"))
        if block.get("server-flavour")
        else None,
    }


@router.get("/v1/accounts/{account_id}/workspaces", status_code=status.HTTP_200_OK)
def list_account_workspaces(
    account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> List[dict]:
    """Manage-workspaces listing. Caller must be an active member of the
    account (any role).

    Driven by the billing index in the catalogs database - one collection-group
    query for the names (`workspaces_billed_to_account`), then that database's
    `$properties` doc per workspace for lock state, the two protection guards
    and the catalog binding. One database, where it used to be two: the names
    came from this service's own `workspaces/{name}` records, which nothing
    kept in step with the workspaces themselves.

    `drop_workspace` deletes the index with the workspace, so a dropped one is
    not in the query's answer. The empty-properties skip below is kept for the
    window between those two deletes, and for an index a backfill wrote for a
    namespace that has since gone: a listing must not name a workspace that no
    longer exists, whatever the index says.

    Rows carry `name` and `billing_account` and nothing else from the billing
    side. `members` is gone deliberately: the array it came from was written
    once at creation and never updated, so it was the membership as it stood
    the day the workspace was made. Who can reach a workspace is the grants'
    answer (`GET /v1/access`, `information_schema.grants`), not a listing's.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)

    accounts_db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account_snap = _account_ref(accounts_db, account_id).get()
    if not account_snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="billing account not found"
        )
    _require_active_account_member(accounts_db, account_id, identity)

    results: List[dict] = []
    try:
        billed = workspaces_billed_to_account(account_id)
    except BillingIndexUnavailable as exc:
        # 504, matching every other dependent-store failure in this module
        # (`_get_catalog_or_404`, the create route's provisioning). Until this
        # was caught it was the one external read here that reached the client
        # as an unhandled 500 - which is what a missing collection-group index
        # looked like from the browser.
        logger.exception(f"list_account_workspaces: billing index unreadable for {account_id!r}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: billing index",
        ) from exc

    for name in sorted(billed):
        data = {"billing_account": account_id}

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

        if not props:
            continue  # dropped: the catalog side of this workspace is gone

        out = _workspace_out(name, data)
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
        # Which catalog backs the workspace - `bound` plus the kind NAME, and
        # deliberately nothing else. The block also carries `config` and an
        # `auth` sub-block; neither belongs in a listing, and the per-workspace
        # `GET /v1/workspaces/{name}/catalog` (owner-or-admin, ciphertext
        # redacted) stays the only way to read the binding itself.
        #
        # Free: `props` IS the `$properties` doc this loop already read for the
        # lock state and the two guards, so no consumer pays a round trip for
        # this. That is the whole point - the UI's fallback is one
        # `GET .../catalog` per unmarked workspace, capped, which is what this
        # field exists to retire.
        out["catalog"] = _catalog_summary(props)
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

    catalog_db = _get_firestore_client(database=get_config("FIRESTORE_DATABASE", "catalogs"))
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

    # How many people currently have this workspace starred, and whether the
    # caller is one of them - one listing answers both, and they are reported
    # together because the page draws ONE control from them (a star toggle
    # carrying its own count). Reported on this route rather than one of its
    # own so the management page, which already awaits this call before its
    # first paint, needs no second round trip and never flashes a state it
    # then corrects.
    #
    # A count, never the names behind it, and filtered against the live
    # grants - see `favourites.star_state` for both decisions.
    #
    # Both fields omitted, not reported as 0/False, when the installed
    # opteryx-catalog is too old to answer: "nobody has starred this" and
    # "this deployment cannot say" are different things to show an owner, and
    # a caller that cannot learn the count cannot use the control either (the
    # write endpoint 501s on the same missing library).
    from app.routes.v1.favourites import star_state

    stars, starred = star_state(catalog_db, name, identity)

    body = {
        "name": name,
        "deletion_protection": guard_is_on(props, DELETION_PROTECTION_PROPERTY),
        "egress_protection": guard_is_on(props, EGRESS_PROTECTION_PROPERTY),
        # Same sub-object the account listing reports, for the same reason
        # this route exists at all: that listing is driven by
        # `where("billing_account", "==", ...)` and cannot see a workspace
        # that predates billing. A catalog marker that silently vanished for
        # exactly those workspaces would repeat the bug this route was added
        # to fix.
        "catalog": _catalog_summary(props),
    }
    if stars is not None:
        body["stars"] = stars
        body["starred"] = starred
    return body


# --------------------------------------------------------------------------
# Deletion is NOT a billing operation. It used to live here (BILL-6:
# DELETE/POST .../restore, a soft-delete with a 24h grace window) - removed.
# The surface is DROP WORKSPACE, a SQL statement authorized by workspace
# ownership (opteryx-access's ACTION_ROLES, same tier as DROP TABLE/VIEW),
# executed through the query engine exactly like ALTER WORKSPACE already is.
# It is immediate and total: opteryx_catalog.OpteryxCatalog.drop_workspace
# drops every dataset/view then the workspace's own $properties doc, no
# tombstone, no restore. deletion_protection (still set via ALTER WORKSPACE,
# still read below) is the only gate, and turning it off is the deliberate
# signal of intent that used to be spread across this route, a lock check,
# and a grace period.
# --------------------------------------------------------------------------

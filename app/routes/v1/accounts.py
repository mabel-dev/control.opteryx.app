"""Accounts endpoints - BILL-2.

`POST/GET/PATCH/DELETE /v1/accounts[/{id}]`, per docs/design/api-v2.md's
Accounts table and Data model section, and docs/design/
implementation-tickets.md's BILL-2 entry.

Follows `app/routes/v1/invoices.py`'s conventions: `Depends(require_bearer_token)`
for auth, FastAPI's own `HTTPException`/`status` for errors, plain dict
returns (this repo doesn't use Pydantic response models for routes). Request
bodies use Pydantic models since they need validation.

Firestore access mirrors the pattern used by `policy.opteryx`'s
`app/routes/v1/access.py`: call `_get_firestore_client()` directly inside
each handler (not via a FastAPI `Depends`), so tests can monkeypatch
`app.routes.v1.accounts._get_firestore_client` to inject a fake.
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

from app.routes.v1 import domain_docs
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.auth.deps import require_sudo_mode
from app.billing_accounts import MEMBERS_SUBCOLLECTION
from app.routes.v1.domain_join import try_domain_join
from app.routes.v1.domain_lock import require_assignment_allowed
from app.routes.v1.domain_lock import token_email
from app.billing_accounts import _account_ref
from app.billing_accounts import _accounts_collection
from app.billing_accounts import _member_ref
from app.billing_accounts import _members_collection
from app.billing_accounts import find_existing_membership
from app.billing_accounts import member_is_person
from app.billing_accounts import new_account_doc
from app.billing_accounts import new_genesis_member_doc
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.workspaces import BillingIndexUnavailable
from app.workspaces import workspaces_billed_to_account

logger = get_logger()

router = APIRouter(tags=["Accounts"])


class AccountCreateRequest(BaseModel):
    name: str
    tax_id: Optional[str] = None
    address: Optional[dict] = None


class AccountUpdateRequest(BaseModel):
    name: Optional[str] = None
    tax_id: Optional[str] = None
    address: Optional[dict] = None
    member_min_age_ms: Optional[int] = None


def _account_out(account_id: str, data: dict) -> dict:
    out = dict(data)
    out["account_id"] = account_id
    return out


def _require_billing_admin(db, account_id: str, identity: str) -> None:
    """Raise 403 unless `identity` has an active `billing_admin` membership
    row on `account_id`."""
    snap = _member_ref(db, account_id, identity).get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not a billing_admin of this account",
        )
    data = snap.to_dict() or {}
    if data.get("status") != "active" or data.get("role") != "billing_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller is not a billing_admin of this account",
        )


def _require_active_member(db, account_id: str, identity: str) -> None:
    """Raise 404 unless `identity` has an active membership row (any role) on
    `account_id`. 404, not 403 - existence of an account another caller
    belongs to shouldn't be distinguishable from it not existing at all.
    """
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active" or not member_is_person(data):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")


@router.post("/v1/accounts", status_code=status.HTTP_201_CREATED, **domain_docs.CREATE_ACCOUNT)
def create_account(
    body: AccountCreateRequest,
    response: Response,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Create a billing account. The caller becomes its first `billing_admin`
    immediately as an active member (not a pending invite) - see
    `new_genesis_member_doc`'s docstring for why.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))

    # Membership is exclusive (api-v2.md: "a user belongs to at most one
    # billing account"). Since the creator becomes an active member of the
    # account they're about to create, that invariant has to be checked here
    # too, not just on the invite/accept path.
    if find_existing_membership(db, identity) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Caller already belongs to a billing account",
        )

    require_sudo_mode(claims, "CREATE_BILLING_ACCOUNT")

    account_doc = new_account_doc(name=body.name, tax_id=body.tax_id, address=body.address)
    account_ref = _accounts_collection(db).document()

    # The domain lock (domain-locking.md §6.5), before anything is written: a
    # user whose address is in a domain another account has verified does not
    # get a fresh account of their own - the registration side door. Where the
    # claim auto-joins they are placed in THAT account instead (§6.1's second
    # trigger): they asked for a billing account and get the right one, with a
    # 200 naming it rather than a 201 for one created. Otherwise
    # `try_domain_join` refuses (409 domain_locked, 403 email_not_confirmed).
    joined = try_domain_join(db, identity, actor=identity, target_account_id=account_ref.id)
    if joined is not None:
        response.status_code = status.HTTP_200_OK
        holder = _account_ref(db, joined["account_id"]).get()
        return _account_out(joined["account_id"], holder.to_dict() or {})

    # No lock applies. Asked again through the one helper every membership
    # write calls, so this site cannot drift from the others.
    require_assignment_allowed(
        db,
        identity=identity,
        target_account_id=account_ref.id,
        actor=identity,
        extra_emails=token_email(claims),
    )

    account_ref.set(account_doc)

    member_doc = new_genesis_member_doc(identity, account_doc["member_min_age_ms"])
    _member_ref(db, account_ref.id, identity).set(member_doc)

    return _account_out(account_ref.id, account_doc)


@router.get("/v1/accounts", status_code=status.HTTP_200_OK)
def list_accounts(claims: Dict[str, Any] = Depends(require_bearer_token)) -> List[dict]:
    """List accounts the caller is an active member of.

    Membership is exclusive (`find_existing_membership`), so this returns at
    most one row in practice - still a list per the design doc's shape, not
    collapsed to a single object.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))

    query = (
        db.collection_group(MEMBERS_SUBCOLLECTION)
        .where("identity", "==", identity)
        .where("status", "==", "active")
    )

    accounts = []
    for member_snap in query.stream():
        # This route reads member rows directly rather than going through
        # `_require_active_member`, so the "not a person" test has to be
        # repeated here - a service account holds an active row, and without
        # this it could enumerate and read the billing account it is attached
        # to (name, tax id, address, plan).
        if not member_is_person(member_snap.to_dict() or {}):
            continue
        account_id = member_snap.reference.parent.parent.id
        account_snap = _account_ref(db, account_id).get()
        if account_snap.exists:
            accounts.append(_account_out(account_id, account_snap.to_dict() or {}))
    return accounts


@router.get("/v1/accounts/{account_id}", status_code=status.HTTP_200_OK)
def get_account(account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Read. Only visible to active members of the account - an account's
    name/tax_id/address are not public to any authenticated caller who
    happens to know or guess an account id.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    _require_active_member(db, account_id, identity)
    return _account_out(account_id, snap.to_dict() or {})


@router.patch("/v1/accounts/{account_id}", status_code=status.HTTP_200_OK)
def update_account(
    account_id: str,
    body: AccountUpdateRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Partial update: name, tax_id, address, member_min_age_ms. Only
    billing_admins of the account may update it.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))

    account_ref = _account_ref(db, account_id)
    snap = account_ref.get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")

    _require_billing_admin(db, account_id, identity)

    updates = body.model_dump(exclude_unset=True)
    if updates:
        account_ref.update(updates)
        snap = account_ref.get()

    return _account_out(account_id, snap.to_dict() or {})


# How long leaving lasts is jobs.opteryx's rule (app/leaving.py); this one is how
# soon it may be used again without somebody at Opteryx agreeing to it.
LEAVING_AGAIN_AFTER_MS = 365 * 24 * 60 * 60 * 1000


@router.post("/v1/accounts/{account_id}/leaving", status_code=status.HTTP_200_OK)
def start_leaving(account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Mark the account as leaving. Only billing_admins may call this.

    For 30 days, exporting the account's own tables is free, and no unpaid invoice,
    spending cap or daily allowance stops it. Storage and other queries are charged
    as normal. Nothing is deleted or closed. 409 if it was already used in the last year.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account_ref = _account_ref(db, account_id)
    snap = account_ref.get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    _require_billing_admin(db, account_id, identity)

    now_ms = int(time.time() * 1000)
    last = (snap.to_dict() or {}).get("leaving_last_started")
    if last and now_ms - last < LEAVING_AGAIN_AFTER_MS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Leaving was already started in the last year. If you need longer, or need it "
                "again, contact support and we will turn it on for you."
            ),
        )

    account_ref.update({"leaving_since": now_ms, "leaving_last_started": now_ms})
    return _account_out(account_id, account_ref.get().to_dict() or {})


@router.delete("/v1/accounts/{account_id}/leaving", status_code=status.HTTP_200_OK)
def cancel_leaving(account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Stop leaving. Exports are charged and limited as normal again."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account_ref = _account_ref(db, account_id)
    if not account_ref.get().exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    _require_billing_admin(db, account_id, identity)

    account_ref.update({"leaving_since": None})
    return _account_out(account_id, account_ref.get().to_dict() or {})


@router.delete("/v1/accounts/{account_id}", status_code=status.HTTP_200_OK)
def delete_account(account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """Soft-delete: `status: deactivated`. Only billing_admins may call this.

    409 if any workspace still references this account. On success, cascades
    to delete every member subdocument - no "deactivated but still has
    members" state should exist afterward.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))

    account_ref = _account_ref(db, account_id)
    snap = account_ref.get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")

    _require_billing_admin(db, account_id, identity)

    # Answered from the billing index in the catalogs database - a
    # collection-group query beside the workspaces themselves, not `db` above
    # and not the `workspaces` collection this service used to keep on the
    # default database, which DROP WORKSPACE never touched and so kept saying
    # "attached" for workspaces that no longer existed.
    #
    # Fails CLOSED. An unreadable index means the attachment is unknown, and
    # deactivating on "unknown" would strand every workspace still billing to
    # this account - so a 504 rather than the empty list the query would
    # otherwise appear to have returned. See `BillingIndexUnavailable`.
    try:
        still_attached = workspaces_billed_to_account(account_id, limit=1)
    except BillingIndexUnavailable as exc:
        logger.exception(f"delete_account: billing index unreadable for {account_id!r}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: billing index",
        ) from exc

    if still_attached:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account still has workspaces attached",
        )

    require_sudo_mode(claims, "DELETE_BILLING_ACCOUNT")

    now_ms = int(time.time() * 1000)
    account_ref.update({"status": "deactivated", "deactivated_at": now_ms})

    for member_snap in _members_collection(db, account_id).stream():
        member_snap.reference.delete()

    updated = account_ref.get()
    return _account_out(account_id, updated.to_dict() or {})

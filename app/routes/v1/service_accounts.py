"""`/v1/accounts/{account_id}/service-accounts` endpoints.

A service account is a machine identity someone creates in
authenticate.opteryx (`POST /service-accounts` there). This is the billing
half of that: the identity is attached to a billing account as a member, so
its usage lands on somebody's bill, and the number of them a plan may hold is
what makes service accounts a paid feature rather than a free way to mint
unbounded identities.

authenticate.opteryx calls these routes when a service account is created and
deleted, forwarding the original caller's JWT rather than holding a
service-to-service credential - the same choice members.py makes when it calls
register.opteryx to send an invite, and for the same reason: the audit trail
should name the human who acted.

The seat is claimed here *before* the identity exists over there. If the
second step fails, authenticate.opteryx releases the seat. The other order
would risk the worse failure: a service account that exists, authenticates,
and is billed to nobody.
"""

from typing import Any
from typing import Dict
from typing import List

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import ROLE_SERVICE_ACCOUNT
from app.billing_accounts import _member_ref
from app.billing_accounts import _members_collection
from app.billing_accounts import count_service_accounts
from app.billing_accounts import effective_plan
from app.billing_accounts import find_existing_membership
from app.billing_accounts import new_service_account_member_doc
from app.billing_accounts import service_account_limit
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from app.routes.v1.members import _get_account
from app.routes.v1.members import _get_membership
from app.routes.v1.members import _require_active_member

logger = get_logger()

router = APIRouter(tags=["Service Accounts"])


class AddServiceAccountRequest(BaseModel):
    # The identity its tokens will carry as `sub` - i.e. the `client_id`
    # authenticate.opteryx knows it by. Same reasoning as InviteMemberRequest's
    # `identity`: this has to be the exact string, because that is what
    # `find_existing_membership` matches when a token is minted. There is no
    # `email` counterpart - nothing is sent anywhere.
    identity: str


def _limit_out(account: dict, account_id: str, used: int) -> dict:
    plan = effective_plan(account_id, account)
    limit = service_account_limit(plan)
    return {"plan": plan, "used": used, "limit": limit}


@router.get("/v1/accounts/{account_id}/service-accounts", status_code=status.HTTP_200_OK)
def list_service_accounts(
    account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """List the service accounts this billing account holds, and the quota.

    Any active member may list. The quota rides along so a caller does not
    have to know the plan table to render "3 of 5 used", and cannot drift from
    what the add route actually enforces.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account(db, account_id)
    _require_active_member(db, account_id, caller_identity)

    service_accounts: List[dict] = []
    for snap in _members_collection(db, account_id).stream():
        data = snap.to_dict() or {}
        if data.get("role") == ROLE_SERVICE_ACCOUNT:
            service_accounts.append(data)

    return {
        "service_accounts": service_accounts,
        "quota": _limit_out(account, account_id, len(service_accounts)),
    }


@router.post("/v1/accounts/{account_id}/service-accounts", status_code=status.HTTP_201_CREATED)
def add_service_account(
    account_id: str,
    body: AddServiceAccountRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Claim a service account seat on this billing account.

    Any active member may add one, not only a billing_admin. It consumes
    quota, which is a billing-relevant act - but it is also the ordinary way a
    developer gives a CI job an identity, and routing every one of those
    through a billing admin would make the feature unusable on exactly the
    team accounts that pay for it. The row records who did it.

    402, not 403, when the plan has no room: the caller is permitted, the plan
    is what is refusing, and the difference is the whole point of the feature
    being an unlock.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    identity = (body.identity or "").strip()
    if not identity:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="identity required")

    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account(db, account_id)
    _require_active_member(db, account_id, caller_identity)

    # Membership is exclusive for machines exactly as it is for people - one
    # identity, one bill. Without this, the same service account could be
    # attached to two accounts and `find_existing_membership` would pick
    # whichever Firestore returned first when its token was minted.
    existing = find_existing_membership(db, identity)
    if existing is not None:
        if existing.get("_account_id") != account_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="identity already belongs to another billing account",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="identity is already a member of this account",
        )

    used = count_service_accounts(db, account_id)
    limit = service_account_limit(effective_plan(account_id, account))
    if limit is not None and used >= limit:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=(
                f"this plan allows {limit} service account{'' if limit == 1 else 's'}"
                if limit
                else "service accounts require a paid plan"
            ),
        )

    doc = new_service_account_member_doc(identity, created_by=caller_identity)
    _member_ref(db, account_id, identity).set(doc)

    logger.info(f"add_service_account: {identity} attached to {account_id} by {caller_identity}")

    return {
        "service_account": doc,
        "quota": _limit_out(account, account_id, used + 1),
    }


@router.delete(
    "/v1/accounts/{account_id}/service-accounts/{identity}", status_code=status.HTTP_200_OK
)
def remove_service_account(
    account_id: str, identity: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """Release a service account's seat.

    Called by authenticate.opteryx when the service account is deleted, and by
    hand to detach one. Deliberately idempotent-ish: a missing row is a 404,
    but removing a row for an identity that no longer exists elsewhere is
    fine - this route does not go looking.

    Any active member may remove one, matching who may add. Note this is NOT
    reachable by the service account itself: `_require_active_member` refuses
    a service_account row, so a machine identity cannot detach itself from the
    bill it runs up.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account(db, account_id)
    _require_active_member(db, account_id, caller_identity)

    target = _get_membership(db, account_id, identity)
    if not target or target.get("role") != ROLE_SERVICE_ACCOUNT:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="service account not found"
        )

    _member_ref(db, account_id, identity).delete()

    logger.info(
        f"remove_service_account: {identity} detached from {account_id} by {caller_identity}"
    )

    return {
        "identity": identity,
        "account_id": account_id,
        "removed": True,
        "quota": _limit_out(account, account_id, count_service_accounts(db, account_id)),
    }

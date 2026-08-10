"""Firestore schema and access helpers for `billing_accounts`.

Document shapes match docs/design/api-v2.md's Data Model section. This
module only provides refs and doc-shape constructors - the actual
`/v1/accounts`, `/v1/accounts/{id}/members`, and payment-method routes are
separate work (BILL-2/3/4 in docs/design/implementation-tickets.md).
"""

import time
from typing import Any
from typing import Optional

ACCOUNTS_COLLECTION = "billing_accounts"
MEMBERS_SUBCOLLECTION = "members"

DEFAULT_MEMBER_MIN_AGE_MS = 24 * 60 * 60 * 1000  # 24h, see api-v2.md's age gate
INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000  # 7 days, see api-v2.md's Members section


def _accounts_collection(db):
    return db.collection(ACCOUNTS_COLLECTION)


def _account_ref(db, account_id: str):
    return _accounts_collection(db).document(account_id)


def _members_collection(db, account_id: str):
    return _account_ref(db, account_id).collection(MEMBERS_SUBCOLLECTION)


def _member_ref(db, account_id: str, identity: str):
    return _members_collection(db, account_id).document(identity)


def new_account_doc(
    name: str, tax_id: Optional[str] = None, address: Optional[dict] = None
) -> dict[str, Any]:
    """Shape for a new `billing_accounts/{id}` document."""
    now_ms = int(time.time() * 1000)
    return {
        "name": name,
        "tax_id": tax_id,
        "address": address,
        "status": "active",
        "plan": "free",
        "member_min_age_ms": DEFAULT_MEMBER_MIN_AGE_MS,
        "payment_method": None,
        "stripe_customer_id": None,
        "created_at": now_ms,
        "deactivated_at": None,
    }


def new_member_doc(identity: str, role: str, invited_by: str) -> dict[str, Any]:
    """Shape for a new `billing_accounts/{id}/members/{identity}` document.

    `identity` is denormalized into the document body (in addition to being
    the document ID) because `find_existing_membership` needs to filter on
    it in a Firestore collection-group query, and Firestore collection-group
    queries filter on fields, not on document IDs across differing parents.
    """
    now_ms = int(time.time() * 1000)
    return {
        "identity": identity,
        "role": role,
        "status": "pending",
        "invited_by": invited_by,
        "invited_at": now_ms,
        "invite_expires_at": now_ms + INVITE_TTL_MS,
        # Set at accept() time, not here - see api-v2.md: the age-gate clock
        # starts on acceptance, and the threshold snapshot is taken then too.
        "min_age_ms": None,
        "added_at": None,
        "eligible_at": None,
    }


def new_genesis_member_doc(identity: str, min_age_ms: int) -> dict[str, Any]:
    """Shape for the account creator's own `members/{identity}` document.

    Unlike `new_member_doc` (the BILL-4 invite flow), the account creator
    becomes an **active** `billing_admin` immediately, not a `pending`
    invite - they didn't invite themselves, so there's nothing to accept.
    The age-gate fields are stamped right away rather than left null: per
    api-v2.md, the age gate reads as a fraud-prevention mechanism (stop a
    create/abuse/get-banned/recreate loop), which only works if the creator
    is gated the same as any invited member - there's no creator carve-out
    in the design.

    `min_age_ms` is the caller's responsibility to pass in - it should be
    the just-created account's own `member_min_age_ms`, mirroring how an
    invited member's `min_age_ms` is a snapshot of the account setting at
    accept() time (see `new_member_doc`'s docstring and api-v2.md's Data
    model section).
    """
    now_ms = int(time.time() * 1000)
    return {
        "identity": identity,
        "role": "billing_admin",
        "status": "active",
        "invited_by": identity,
        "invited_at": now_ms,
        "invite_expires_at": now_ms + INVITE_TTL_MS,
        "min_age_ms": min_age_ms,
        "added_at": now_ms,
        "eligible_at": now_ms + min_age_ms,
    }


def find_existing_membership(db, identity: str) -> Optional[dict]:
    """Return the caller's existing active/pending membership row, if any.

    Membership is exclusive (api-v2.md: "a user belongs to at most one
    billing account") - checked via a collection-group query across every
    account's `members` subcollection, not a per-account lookup, since the
    caller's account isn't known in advance (that's what this is finding).

    Requires a Firestore composite index on the `members` collection group:
    (identity ASC, status ASC). Not present in this repo - Firestore index
    config isn't checked into any repo in this fleet, so this needs to be
    created via the GCP console/gcloud before this query will run.
    """
    query = (
        db.collection_group(MEMBERS_SUBCOLLECTION)
        .where("identity", "==", identity)
        .where("status", "in", ["pending", "active"])
        .limit(1)
    )
    docs = list(query.stream())
    if not docs:
        return None
    doc = docs[0]
    data = doc.to_dict() or {}
    data["_account_id"] = doc.reference.parent.parent.id
    return data


def new_payment_method(
    stripe_payment_method_id: str, brand: str, last4: str
) -> dict[str, Any]:
    """Shape for the embedded `payment_method` field on an account doc.

    Single slot, not a subcollection - api-v2.md: "one payment method at a
    time". Attaching a new one replaces this field entirely.
    """
    return {
        "stripe_payment_method_id": stripe_payment_method_id,
        "brand": brand,
        "last4": last4,
        "added_at": int(time.time() * 1000),
    }

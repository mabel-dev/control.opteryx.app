"""Firestore schema and access helpers for `billing_accounts`.

Document shapes match docs/design/api-v2.md's Data Model section. This
module only provides refs and doc-shape constructors - the actual
`/v1/accounts`, `/v1/accounts/{id}/members`, and payment-method routes are
separate work (BILL-2/3/4 in docs/design/implementation-tickets.md).
"""

import datetime
import time
from typing import Any
from typing import Iterable
from typing import Optional

ACCOUNTS_COLLECTION = "billing_accounts"
MEMBERS_SUBCOLLECTION = "members"
INVOICES_SUBCOLLECTION = "invoices"
SPEND_SUBCOLLECTION = "spend"

# Where an account stands on paying what it owes. Absent reads as active.
#
# Derived, never set directly: `billing_status_from_invoices` recomputes it from
# the invoice documents every time one changes. Stripe delivers webhook events
# out of order and more than once, so a status that each event nudged would end
# up wherever the last-delivered event left it, not where the invoices are.
BILLING_STATUS_ACTIVE = "active"
BILLING_STATUS_PAST_DUE = "past_due"
BILLING_STATUS_SUSPENDED = "suspended"

# Invoice document `status`. `open`/`paid`/`void`/`uncollectible` are Stripe's
# own words; `past_due` is ours, for an open invoice whose last charge failed,
# and `nothing_due` is a month that was assessed and came to zero, so the
# history shows it was looked at rather than skipped.
INVOICE_DRAFT = "draft"
INVOICE_OPEN = "open"
INVOICE_PAST_DUE = "past_due"
INVOICE_PAID = "paid"
INVOICE_VOID = "void"
INVOICE_UNCOLLECTIBLE = "uncollectible"
INVOICE_NOTHING_DUE = "nothing_due"

#: Percentages of the spending cap that notify the account's billing admins,
#: each once per period. Reaching 100 also stops new queries until the period
#: rolls over or the cap is raised.
SPEND_ALERT_THRESHOLDS = (50, 90, 100)

BLOCK_PAYMENT_FAILED = "payment_failed"
BLOCK_SPEND_CAP = "spend_cap_reached"

DEFAULT_MEMBER_MIN_AGE_MS = 24 * 60 * 60 * 1000  # 24h, see api-v2.md's age gate
INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000  # 7 days, see api-v2.md's Members section

# Plans. See api-v2.md's Plans section for the full table.
#
# **Every plan is metered** - usage events are written for all of them,
# including `house` (opteryx-core's `write_billing_event` has no exemption
# path, and shouldn't gain one: house usage still needs to be visible). What
# the plan decides is whether *limits* are enforced, and who gets charged.
PLAN_FREE = "free"
PLAN_PREPAID = "prepaid"
PLAN_PAYG = "payg"
PLAN_HOUSE = "house"

PLANS = (PLAN_FREE, PLAN_PREPAID, PLAN_PAYG, PLAN_HOUSE)

#: Plans whose usage is capped. The complement (`payg`, `house`) is uncapped.
LIMITED_PLANS = frozenset({PLAN_FREE, PLAN_PREPAID})

#: The house account: internal queries, system tasks, and any usage that
#: arrives without an identified billing account. Must match opteryx-core's
#: `opteryx.managers.billing.DEFAULT_BILLING_ACCOUNT` - that constant is the
#: fallback `billing_account` stamped onto unattributed billing events, so the
#: house account document uses it as its Firestore document ID rather than an
#: auto-generated one.
#:
#: The document already exists, on `plan: "house"`. It was not created through
#: `POST /v1/accounts` (that allocates an auto-ID and starts on `free`), so it
#: may predate fields `new_account_doc` writes - `effective_plan` resolves the
#: house branch before touching `payment_method` for exactly that reason.
HOUSE_ACCOUNT_ID = "opteryx"


# Roles on a member row. The first two are people; the third is not, and is
# deliberately outside the set the invite and role-change routes accept - a
# service account must never be promotable to billing_admin, and a human must
# never be demotable into a row that bypasses the age gate.
ROLE_BILLING_ADMIN = "billing_admin"
ROLE_MEMBER = "member"
ROLE_SERVICE_ACCOUNT = "service_account"

#: How many service accounts each **effective** plan may hold; `None` is
#: unlimited. `free` is zero on purpose - this is the feature unlock. A machine
#: identity that can be granted access to data is exactly the thing a free
#: account should not be able to mint an unbounded supply of, and pinning the
#: limit to `effective_plan` rather than the stored `plan` means detaching the
#: card closes the door the same way it drops usage back to free-tier limits.
#:
#: Existing service accounts are NOT deleted when an account falls back to
#: free - nothing here revokes, it only refuses to add. Silently breaking a
#: customer's CI because a card expired is not a downgrade, it is an outage.
SERVICE_ACCOUNT_LIMITS = {
    PLAN_FREE: 0,
    PLAN_PREPAID: 5,
    PLAN_PAYG: 25,
    PLAN_HOUSE: None,
}


def service_account_limit(plan: str) -> Optional[int]:
    """How many service accounts `plan` may hold, or None for unlimited.

    An unknown or missing plan gets the free-plan limit, for the same reason
    `plan_is_limited` treats it as limited: a typo'd field should not be a way
    to mint identities.
    """
    return SERVICE_ACCOUNT_LIMITS.get(plan, SERVICE_ACCOUNT_LIMITS[PLAN_FREE])


def plan_is_limited(plan: str) -> bool:
    """Whether `plan` has usage limits enforced against it.

    Unknown/missing plans are treated as limited - failing closed, since the
    alternative is handing out uncapped usage on a typo'd or absent field.
    """
    return plan not in (PLAN_PAYG, PLAN_HOUSE)


def effective_plan(account_id: Optional[str], account: Optional[dict]) -> str:
    """Resolve the plan actually in force for a caller.

    The `plan` field on the account document is *intent*; this is what's
    enforced. They differ because two of the transitions are driven by state
    outside that field:

    - **No billing account at all** (`account_id is None`, the common day-0
      state per api-v2.md's free-plan default) resolves to `free`.
    - **No payment method attached** resolves to `free`, whatever `plan`
      says. This applies to `prepaid` too, not just `payg`: detaching the
      card drops the account back to free-tier limits regardless of any
      remaining credit balance.
    - **`house` is reserved to the house account.** `plan: "house"` on any
      other document is ignored and resolved normally, so an errant write to
      some other account's `plan` field can't mint uncapped usage. The house
      account is exempt from the payment-method rule - it is never charged,
      so it never has a card attached.
    """
    if account_id is None or account is None:
        return PLAN_FREE

    plan = account.get("plan")

    if plan == PLAN_HOUSE:
        return PLAN_HOUSE if account_id == HOUSE_ACCOUNT_ID else PLAN_FREE

    if account.get("payment_method") is None:
        return PLAN_FREE

    return plan if plan in (PLAN_PREPAID, PLAN_PAYG) else PLAN_FREE


def billing_period(now: Optional[datetime.datetime] = None) -> str:
    """The `YYYYMM` billing period `now` falls in. UTC, matching `charges_daily`'s day boundary."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return now.astimezone(datetime.timezone.utc).strftime("%Y%m")


def billing_block_reason(
    account_id: Optional[str], account: Optional[dict], now: Optional[datetime.datetime] = None
) -> Optional[str]:
    """Why queries billed to this account must be refused, or None to allow them.

    The query front doors (jobs, odata, flight) carry vendored copies of this
    function; this is the original. Keep them in step.

    - `suspended` - Stripe exhausted its retries on an invoice, or it was marked
      uncollectible. Cleared when the invoice is paid.
    - The spending cap was reached this period. `cap_reached_period` names the
      period it was reached in, so the block lifts by itself at rollover without
      anything having to run at midnight.

    The house account is never blocked, and a caller with no account document
    (an identity billing to itself) has nothing here to block on.
    """
    if account_id is None or account is None or account_id == HOUSE_ACCOUNT_ID:
        return None
    if account.get("billing_status") == BILLING_STATUS_SUSPENDED:
        return BLOCK_PAYMENT_FAILED
    reached = account.get("cap_reached_period")
    if reached and reached == billing_period(now):
        return BLOCK_SPEND_CAP
    return None


def billing_status_from_invoices(invoices: Iterable[dict]) -> str:
    """Where the account stands, given every invoice it has.

    Suspended once anything is uncollectible or Stripe has given up retrying;
    past due while a retry is still pending; otherwise active.
    """
    status = BILLING_STATUS_ACTIVE
    for inv in invoices:
        state = inv.get("status")
        if state == INVOICE_UNCOLLECTIBLE:
            return BILLING_STATUS_SUSPENDED
        if state == INVOICE_PAST_DUE:
            if inv.get("retries_exhausted"):
                return BILLING_STATUS_SUSPENDED
            status = BILLING_STATUS_PAST_DUE
    return status


def refresh_billing_status(db, account_id: str) -> str:
    """Recompute and store the account's `billing_status` from its invoices."""
    invoices = [s.to_dict() or {} for s in _invoices_collection(db, account_id).stream()]
    new_status = billing_status_from_invoices(invoices)
    account_ref = _account_ref(db, account_id)
    snap = account_ref.get()
    current = (snap.to_dict() or {}).get("billing_status") if snap.exists else None
    if (current or BILLING_STATUS_ACTIVE) != new_status:
        account_ref.update(
            {"billing_status": new_status, "billing_status_at": int(time.time() * 1000)}
        )
    return new_status


def spend_alerts_still_met(notified: Iterable[int], mtd_minor: int, cap_minor: Optional[int]) -> list:
    """The already-sent thresholds that still hold under `cap_minor`.

    Run when the cap changes: raising it re-arms every threshold the new cap
    puts back out of reach, so 90% notifies again on the way to the new limit.
    """
    if not cap_minor or cap_minor <= 0:
        return []
    return sorted(t for t in notified if mtd_minor * 100 >= cap_minor * t)


def _accounts_collection(db):
    return db.collection(ACCOUNTS_COLLECTION)


def _account_ref(db, account_id: str):
    return _accounts_collection(db).document(account_id)


def _members_collection(db, account_id: str):
    return _account_ref(db, account_id).collection(MEMBERS_SUBCOLLECTION)


def _member_ref(db, account_id: str, identity: str):
    return _members_collection(db, account_id).document(identity)


def _invoices_collection(db, account_id: str):
    return _account_ref(db, account_id).collection(INVOICES_SUBCOLLECTION)


def _invoice_ref(db, account_id: str, period: str):
    return _invoices_collection(db, account_id).document(period)


def _spend_ref(db, account_id: str, period: str):
    return _account_ref(db, account_id).collection(SPEND_SUBCOLLECTION).document(period)


def billing_admin_identities(db, account_id: str) -> list:
    """Active billing admins of the account - who hears about its bills."""
    return [
        snap.id
        for snap in _members_collection(db, account_id).stream()
        if (snap.to_dict() or {}).get("role") == ROLE_BILLING_ADMIN
        and (snap.to_dict() or {}).get("status") == "active"
    ]


def identity_email(db, identity: str) -> Optional[str]:
    """An email address for `identity`, from its verified IdP links.

    `clients/{identity}/identities` is authenticate.opteryx's document; read
    here, never written.
    """
    for snap in db.collection("clients").document(identity).collection("identities").stream():
        email = (snap.to_dict() or {}).get("email")
        if email:
            return email
    return None


def new_account_doc(
    name: str, tax_id: Optional[str] = None, address: Optional[dict] = None
) -> dict[str, Any]:
    """Shape for a new `billing_accounts/{id}` document.

    Starts on `free` - a brand-new account has no payment method, so
    `effective_plan` would resolve it to `free` regardless of what were
    written here.
    """
    now_ms = int(time.time() * 1000)
    return {
        "name": name,
        "tax_id": tax_id,
        "address": address,
        "status": "active",
        "plan": PLAN_FREE,
        "member_min_age_ms": DEFAULT_MEMBER_MIN_AGE_MS,
        "payment_method": None,
        "stripe_customer_id": None,
        "billing_email": None,
        "billing_status": BILLING_STATUS_ACTIVE,
        # Pence, GBP. None is no cap.
        "spend_cap": None,
        "cap_reached_period": None,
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


def new_service_account_member_doc(identity: str, created_by: str) -> dict[str, Any]:
    """Shape for a service account's `members/{identity}` document.

    A service account is a member of a billing account the same way a person
    is - that is what makes its usage land on someone's bill, through the same
    `find_existing_membership` lookup authenticate.opteryx already does when
    it mints a token. It is not a person, though, and three fields say so:

    - **`role` is `service_account`,** outside the set the invite and
      role-change routes accept. It can never be made a billing_admin, and
      `_require_active_member` refuses it outright - an active member row must
      not hand a machine identity read access to invoices, members and payment
      methods.
    - **No invite.** `new_member_doc` writes a `pending` row with a 7-day
      clock for a human to accept; there is nobody here to accept it, so this
      is `active` immediately, the same as `new_genesis_member_doc`.
    - **No age gate.** `eligible_at` is now. The gate exists to stop a
      create/abuse/get-banned/recreate loop by a *person*, and the person who
      created this one has already served it on an account that has already
      served it - gating again would only mean a new service account
      mysteriously cannot work for its first day. It adds no protection: an
      operator who has cleared their own gate can already consume directly.
    """
    now_ms = int(time.time() * 1000)
    return {
        "identity": identity,
        "role": ROLE_SERVICE_ACCOUNT,
        "status": "active",
        "invited_by": created_by,
        "invited_at": now_ms,
        # Nothing to accept, so nothing to expire.
        "invite_expires_at": None,
        "min_age_ms": 0,
        "added_at": now_ms,
        "eligible_at": now_ms,
    }


def member_is_person(member: Optional[dict]) -> bool:
    """Whether a member row belongs to a human.

    Every "is the caller an active member" check in this service has to ask
    this, and there are four of them (accounts, members, payment methods,
    workspaces), so the test lives here rather than four times over.

    A service account holds a real, active member row - that is what puts its
    usage on a bill - but it is a machine identity, and an active row must not
    be mistaken for permission to read invoices, list the people on the
    account, or touch the card. The `billing_admin` checks are already safe by
    construction (a service account's role is never `billing_admin`); the
    any-active-member checks are not, and this is what they call.
    """
    return bool(member) and member.get("role") != ROLE_SERVICE_ACCOUNT


def count_service_accounts(db, account_id: str) -> int:
    """How many service accounts this billing account currently holds."""
    return sum(
        1
        for snap in _members_collection(db, account_id).stream()
        if (snap.to_dict() or {}).get("role") == ROLE_SERVICE_ACCOUNT
    )


def find_existing_membership(db, identity: str) -> Optional[dict]:
    """Return the caller's existing active/pending membership row, if any.

    Membership is exclusive (api-v2.md: "a user belongs to at most one
    billing account") - checked via a collection-group query across every
    account's `members` subcollection, not a per-account lookup, since the
    caller's account isn't known in advance (that's what this is finding).

    Requires a Firestore composite index on the `members` collection group:
    (identity ASC, status ASC). Declared in opteryx-infra
    `firestore-terraform/main.tf` as `members_identity_status` - that config is
    what decides the index exists, not a gcloud command run by hand.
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


def new_payment_method(stripe_payment_method_id: str, brand: str, last4: str) -> dict[str, Any]:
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

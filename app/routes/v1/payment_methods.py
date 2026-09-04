"""Payment methods & payments endpoints - BILL-3.

Shapes and semantics per docs/design/api-v2.md's "Payment methods &
payments" endpoint table and the `billing_accounts/{account_id}.payment_method`
data model section: a single embedded `payment_method` field on the account
doc (no subcollection - "one payment method at a time"), replaced wholesale
on re-attach.

billing.opteryx never touches raw card data (PCI scope) - the client
tokenizes a card into a Stripe `PaymentMethod` id via Stripe.js/Elements
client-side, and only that opaque id (plus the display fields Stripe's API
already handed the client - `brand`/`last4`) ever reaches this service.

This is greenfield: no existing Stripe integration anywhere in this fleet to
match conventions from. Judgment calls made here, to carry forward:

- Real server-side Stripe SDK calls are used (not just trusting
  client-supplied fields) - `stripe.PaymentMethod.retrieve()` to verify the
  token is real before trusting it, `stripe.PaymentMethod.detach()` when
  replacing/removing so the old method isn't orphaned on Stripe's side, and
  a real `stripe.PaymentIntent.create(..., confirm=True)` for the ad hoc
  charge endpoint - this moves real money, so a stubbed fake-success
  response would be actively misleading.
- Deliberately NOT building a Stripe Customer object / attaching the
  payment method to a customer. That's the "full Stripe customer/subscription
  system" this ticket explicitly warns against over-building - a
  PaymentIntent can reference a PaymentMethod id directly for an immediate,
  synchronous confirm without a Customer existing. `stripe_customer_id` on
  the account doc (see billing_accounts.new_account_doc) is left for
  whichever future ticket actually needs recurring/off-session billing.
- Authorization: any *active* member (any role) of the account, not just
  billing_admin - api-v2.md's accounts table explicitly restricts PATCH/
  DELETE to billing_admin but says nothing of the sort for payment methods,
  so this follows the narrower, explicitly-stated restriction rather than
  inventing one.
- The Stripe secret key is read from a plain `STRIPE_SECRET_KEY` env var,
  not routed through app/secret_store.py. That module is purpose-built for
  the JWT signing-key rotation scheme (date-keyed secret pairs, kid lookup,
  public/private PEM shapes) - a structural mismatch for a single long-lived
  opaque API key. A plain env var also matches how this same service already
  reads other secrets-adjacent config (`AUTH_URL`/`JWT_ISSUER`/
  `DATA_AUDIENCE` in app/auth/deps.py).

Follows `app/routes/v1/accounts.py` (BILL-2)'s conventions: `Depends(require_bearer_token)`
for auth, FastAPI's own `HTTPException`/`status` for errors, plain dict
returns, Pydantic models only for request-body validation. Firestore access
calls `_get_firestore_client()` directly inside each handler (not via a
FastAPI `Depends`), so tests can monkeypatch
`app.routes.v1.payment_methods._get_firestore_client` to inject a fake -
see `tests/test_payment_methods_endpoints.py`, which reuses the shared
`tests/fakes.py::FakeFirestore` double `tests/test_accounts_endpoints.py`
introduced.
"""

import os
from typing import Any
from typing import Dict
from typing import Optional

import stripe
from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import member_is_person
from app.billing_accounts import new_payment_method
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Payment Methods"])


class AttachPaymentMethodRequest(BaseModel):
    """Body for POST /v1/accounts/{id}/payment-methods.

    `brand`/`last4` are display-only fields Stripe's API already returned to
    the client when the PaymentMethod was created via Stripe.js/Elements -
    passed along here rather than this service re-deriving them, though the
    id itself is independently verified server-side (see attach_payment_method).
    """

    stripe_payment_method_id: str
    brand: str
    last4: str


class CreatePaymentRequest(BaseModel):
    """Body for POST /v1/accounts/{id}/payments. `amount` is in the smallest
    currency unit (cents for USD), matching Stripe's own convention."""

    amount: int
    currency: str = "usd"
    description: Optional[str] = None


def _configure_stripe():
    """Return the `stripe` module configured with the service's secret key.

    Raises 500 if STRIPE_SECRET_KEY isn't set, rather than silently
    proceeding unauthenticated against Stripe's API.
    """
    api_key = os.environ.get("STRIPE_SECRET_KEY")
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stripe is not configured (STRIPE_SECRET_KEY missing)",
        )
    stripe.api_key = api_key
    return stripe


def _get_account_or_404(db, account_id: str) -> Dict[str, Any]:
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return snap.to_dict() or {}


def _require_active_member(db, account_id: str, identity: str) -> None:
    """Any active member (any role) may manage the account's payment method.

    api-v2.md doesn't restrict payment-method management to billing_admins
    the way it restricts account PATCH/DELETE, so this defaults to "any
    active member" rather than inventing a stricter role check.

    404, not 403, for a non-member - matching accounts.py's `get_account`:
    an account another caller belongs to shouldn't be distinguishable from
    one that doesn't exist.
    """
    member_snap = _member_ref(db, account_id, identity).get()
    data = member_snap.to_dict() if member_snap.exists else None
    if not data or data.get("status") != "active" or not member_is_person(data):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")


@router.post("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_200_OK)
def attach_payment_method(
    account_id: str,
    body: AttachPaymentMethodRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Attach a Stripe payment method, replacing whatever's already attached.

    Verifies the token against Stripe's API before trusting it, then - if a
    different payment method was already attached - detaches the old one on
    Stripe's side so it isn't left orphaned there.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)

    sdk = _configure_stripe()
    try:
        sdk.PaymentMethod.retrieve(body.stripe_payment_method_id)
    except sdk.error.StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid Stripe payment method: {exc.user_message or str(exc)}",
        ) from exc

    existing = account.get("payment_method")
    existing_id = (existing or {}).get("stripe_payment_method_id")
    if existing_id and existing_id != body.stripe_payment_method_id:
        try:
            sdk.PaymentMethod.detach(existing_id)
        except sdk.error.StripeError as exc:
            # Best-effort: don't block the new attach on a stale/already-gone
            # payment method failing to detach on Stripe's side.
            # Single pre-formatted arg rather than %-style with separate args:
            # house style now, though it was once required - see the note at
            # the top of app/core.py.
            logger.warning(
                f"attach_payment_method: failed to detach previous Stripe payment "
                f"method {existing_id} for account {account_id}: {exc}"
            )

    pm = new_payment_method(
        stripe_payment_method_id=body.stripe_payment_method_id,
        brand=body.brand,
        last4=body.last4,
    )
    _account_ref(db, account_id).update({"payment_method": pm})
    return pm


@router.get("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_200_OK)
def get_payment_method(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Optional[dict]:
    """Return the single attached payment method, or `null` if none is attached.

    A bare `null` (rather than e.g. a 404) is used because "no payment
    method attached" is a normal, expected state for this resource - not an
    error - matching how `billing_account: null` is treated as a normal
    free-tier state elsewhere in this design.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    return account.get("payment_method")


@router.delete("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_204_NO_CONTENT)
def detach_payment_method(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> None:
    """Detach the account's payment method, if any. Idempotent - detaching
    when nothing is attached is a no-op 204, not an error."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)

    existing = account.get("payment_method")
    existing_id = (existing or {}).get("stripe_payment_method_id")
    if existing_id:
        sdk = _configure_stripe()
        try:
            sdk.PaymentMethod.detach(existing_id)
        except sdk.error.StripeError as exc:
            logger.warning(
                f"detach_payment_method: failed to detach Stripe payment method "
                f"{existing_id} for account {account_id}: {exc}"
            )

    _account_ref(db, account_id).update({"payment_method": None})
    return None


@router.post("/v1/accounts/{account_id}/payments", status_code=status.HTTP_201_CREATED)
def create_payment(
    account_id: str,
    body: CreatePaymentRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Ad hoc charge against the account's attached payment method.

    400 if no payment method is attached. A real `PaymentIntent` is created
    and confirmed synchronously against the attached Stripe payment method
    id - this moves real money, so this deliberately does not fake a
    successful response; a Stripe failure surfaces as 402.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)

    payment_method = account.get("payment_method")
    stripe_pm_id = (payment_method or {}).get("stripe_payment_method_id")
    if not stripe_pm_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No payment method attached to this account",
        )

    sdk = _configure_stripe()
    try:
        intent = sdk.PaymentIntent.create(
            amount=body.amount,
            currency=body.currency,
            payment_method=stripe_pm_id,
            description=body.description,
            confirm=True,
            off_session=True,
        )
    except sdk.error.StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"Payment failed: {exc.user_message or str(exc)}",
        ) from exc

    return {
        "id": intent["id"],
        "status": intent["status"],
        "amount": intent["amount"],
        "currency": intent["currency"],
    }

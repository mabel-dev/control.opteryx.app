"""Payment methods: saving a card that can be charged later, without the customer present.

A card is saved in two steps so it carries the customer's consent to off-session
charges (required for UK and EU cards under strong customer authentication):

1. `POST /v1/accounts/{id}/setup-intents` makes sure the account has a Stripe
   Customer and returns a SetupIntent client secret.
2. The browser confirms that SetupIntent with Stripe.js (`confirmCardSetup`),
   which runs any 3-D Secure challenge and attaches the card to the Customer.
3. `POST /v1/accounts/{id}/payment-methods` with the resulting PaymentMethod id
   records it and makes it the Customer's default for invoices.

This service never sees card data - only Stripe's opaque ids. The month's
invoice is raised and charged by xb500's `issue_invoices`; Stripe's events about
it arrive at `app/routes/v1/stripe_webhook.py`.

Saving a card moves an account on `free` to `payg`: that is the act of choosing
to be billed. Removing it does not move the plan back - `effective_plan` already
treats a card-less account as free - so re-adding a card resumes billing without
a second decision. Both are billing_admin-only, because both commit the account
to being charged or stop it being chargeable.

All three writes need sudo mode. The setup intent does too, so that the code is
asked for before the customer goes through 3-D Secure, not after.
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
from app.auth.deps import require_sudo_mode
from app.billing_accounts import INVOICE_PAID
from app.billing_accounts import INVOICE_PAST_DUE
from app.billing_accounts import INVOICE_UNCOLLECTIBLE
from app.billing_accounts import PLAN_FREE
from app.billing_accounts import PLAN_PAYG
from app.billing_accounts import ROLE_BILLING_ADMIN
from app.billing_accounts import _account_ref
from app.billing_accounts import _invoices_collection
from app.billing_accounts import _member_ref
from app.billing_accounts import identity_email
from app.billing_accounts import is_stripe_test_account
from app.billing_accounts import member_is_person
from app.billing_accounts import new_payment_method
from app.billing_accounts import refresh_billing_status
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Payment Methods"])


class AttachPaymentMethodRequest(BaseModel):
    """Body for POST /v1/accounts/{id}/payment-methods.

    Brand and last four are read back from Stripe rather than taken from the
    body. The two optional fields are accepted only so an older Studio build
    does not fail validation.
    """

    stripe_payment_method_id: str
    brand: Optional[str] = None
    last4: Optional[str] = None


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


def _stripe_for(account: dict):
    """`(sdk, opts)` for this account: pass `**opts` to every Stripe call.

    `opts` is empty for a live account. For a test account it carries the test
    key on the call itself: `stripe.api_key` is shared by every request in the
    process, so it only ever holds the live key.
    """
    sdk = _configure_stripe()
    if not is_stripe_test_account(account):
        return sdk, {}
    test_key = os.environ.get("STRIPE_TEST_SECRET_KEY") or ""
    if not test_key.startswith(("sk_test_", "rk_test_")):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stripe test mode is not configured (STRIPE_TEST_SECRET_KEY)",
        )
    return sdk, {"api_key": test_key}


def as_dict(obj) -> dict:
    """A Stripe response as a plain dict. Since stripe-python 8 they are not dicts, and `.get` raises."""
    return obj.to_dict() if hasattr(obj, "to_dict") else dict(obj or {})


def _db():
    return _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))


def _get_account_or_404(db, account_id: str) -> Dict[str, Any]:
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return snap.to_dict() or {}


def _member(db, account_id: str, identity: str) -> Optional[dict]:
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active" or not member_is_person(data):
        return None
    return data


def _require_active_member(db, account_id: str, identity: str) -> dict:
    """404, not 403, for a non-member: an account someone else belongs to should
    be indistinguishable from one that does not exist."""
    member = _member(db, account_id, identity)
    if member is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found")
    return member


def _require_billing_admin(db, account_id: str, identity: str) -> None:
    member = _require_active_member(db, account_id, identity)
    if member.get("role") != ROLE_BILLING_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a billing admin can change how this account pays",
        )


def _ensure_customer(sdk, opts: dict, db, account_id: str, account: dict, identity: str) -> str:
    """The account's Stripe Customer id, creating the Customer on first use.

    The idempotency key makes two concurrent first calls produce one Customer
    rather than two, one of which would be orphaned.
    """
    existing = account.get("stripe_customer_id")
    if existing:
        return existing

    email = account.get("billing_email") or identity_email(db, identity)
    customer = sdk.Customer.create(
        name=account.get("name") or account_id,
        email=email,
        metadata={"account_id": account_id},
        idempotency_key=f"opteryx-customer-{account_id}",
        **opts,
    )
    _account_ref(db, account_id).update(
        {"stripe_customer_id": customer["id"], "billing_email": email}
    )
    return customer["id"]


@router.post("/v1/accounts/{account_id}/setup-intents", status_code=status.HTTP_201_CREATED)
def create_setup_intent(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Start saving a card: a SetupIntent for the browser to confirm with Stripe.js."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    account = _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)
    require_sudo_mode(claims, "CHANGE_CARD")

    sdk, opts = _stripe_for(account)
    try:
        customer_id = _ensure_customer(sdk, opts, db, account_id, account, identity)
        intent = sdk.SetupIntent.create(
            customer=customer_id,
            usage="off_session",
            # Cards only, matching the billing page's Payment Element. API
            # 2026-11-18.endive (stripe 17) removed `payment_method_types`.
            allowed_payment_method_types=["card"],
            metadata={"account_id": account_id},
            **opts,
        )
    except sdk.error.StripeError as exc:
        logger.warning(f"create_setup_intent: Stripe refused for account {account_id}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Stripe could not start saving a card: {exc.user_message or str(exc)}",
        ) from exc

    return {"client_secret": intent["client_secret"], "customer_id": customer_id}


def _retry_unpaid_invoices(sdk, opts: dict, db, account_id: str, payment_method_id: str) -> int:
    """Charge every unpaid invoice to the card just saved. Returns how many were paid.

    Best-effort: a card that is declined again leaves the invoice where it was.
    The webhook would mark a paid invoice anyway; marking it here too means the
    page the customer is looking at shows the account restored straight away.
    """
    paid = 0
    for snap in _invoices_collection(db, account_id).stream():
        inv = snap.to_dict() or {}
        if inv.get("status") not in (INVOICE_PAST_DUE, INVOICE_UNCOLLECTIBLE):
            continue
        stripe_id = inv.get("stripe_invoice_id")
        if not stripe_id:
            continue
        try:
            result = as_dict(
                sdk.Invoice.pay(
                    stripe_id, payment_method=payment_method_id, off_session=True, **opts
                )
            )
        except sdk.error.StripeError as exc:
            logger.warning(f"retry of invoice {stripe_id} for account {account_id} failed: {exc}")
            continue
        if result.get("status") == "paid":
            paid_at = (result.get("status_transitions") or {}).get("paid_at")
            snap.reference.update(
                {"status": INVOICE_PAID, "paid_at": paid_at * 1000 if paid_at else None}
            )
            paid += 1
    if paid:
        refresh_billing_status(db, account_id)
    return paid


@router.post("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_200_OK)
def attach_payment_method(
    account_id: str,
    body: AttachPaymentMethodRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Record a card confirmed through a SetupIntent, replacing any previous card.

    The card must already be attached to this account's Stripe Customer, which
    confirming the SetupIntent does. A PaymentMethod that is not is refused: it
    carries no consent to be charged later, and the first invoice would fail.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    account = _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)
    require_sudo_mode(claims, "CHANGE_CARD")

    customer_id = account.get("stripe_customer_id")
    if not customer_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Start with POST /v1/accounts/{id}/setup-intents",
        )

    sdk, opts = _stripe_for(account)
    try:
        pm = as_dict(sdk.PaymentMethod.retrieve(body.stripe_payment_method_id, **opts))
    except sdk.error.StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid Stripe payment method: {exc.user_message or str(exc)}",
        ) from exc

    if pm.get("customer") != customer_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This card was not saved through this account's setup intent",
        )

    try:
        sdk.Customer.modify(
            customer_id,
            invoice_settings={"default_payment_method": body.stripe_payment_method_id},
            **opts,
        )
    except sdk.error.StripeError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Stripe could not make this card the default: {exc.user_message or str(exc)}",
        ) from exc

    existing_id = (account.get("payment_method") or {}).get("stripe_payment_method_id")
    if existing_id and existing_id != body.stripe_payment_method_id:
        try:
            sdk.PaymentMethod.detach(existing_id, **opts)
        except sdk.error.StripeError as exc:
            logger.warning(
                f"attach_payment_method: failed to detach previous Stripe payment "
                f"method {existing_id} for account {account_id}: {exc}"
            )

    card = pm.get("card") or {}
    saved = new_payment_method(
        stripe_payment_method_id=body.stripe_payment_method_id,
        brand=card.get("brand") or body.brand or "card",
        last4=card.get("last4") or body.last4 or "",
    )
    updates: Dict[str, Any] = {"payment_method": saved}
    if account.get("plan") in (None, PLAN_FREE):
        updates["plan"] = PLAN_PAYG
    _account_ref(db, account_id).update(updates)

    _retry_unpaid_invoices(sdk, opts, db, account_id, body.stripe_payment_method_id)
    return saved


@router.get("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_200_OK)
def get_payment_method(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> Optional[dict]:
    """The attached card, or `null` - having none is the normal free-plan state, not an error."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    return account.get("payment_method")


@router.delete("/v1/accounts/{account_id}/payment-methods", status_code=status.HTTP_204_NO_CONTENT)
def detach_payment_method(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> None:
    """Remove the card. Idempotent.

    Usage already incurred while the card was on file is still invoiced at the
    end of the month; with no card that invoice fails and the account goes past
    due like any other failed payment.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    account = _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)
    require_sudo_mode(claims, "CHANGE_CARD")

    existing_id = (account.get("payment_method") or {}).get("stripe_payment_method_id")
    if existing_id:
        sdk, opts = _stripe_for(account)
        try:
            sdk.PaymentMethod.detach(existing_id, **opts)
        except sdk.error.StripeError as exc:
            logger.warning(
                f"detach_payment_method: failed to detach Stripe payment method "
                f"{existing_id} for account {account_id}: {exc}"
            )

    _account_ref(db, account_id).update({"payment_method": None})
    return None

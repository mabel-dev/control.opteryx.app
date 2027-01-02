"""Stripe webhook: what happened to an invoice after xb500 raised it.

Stripe calls this; nobody else can. The signature on every request is checked
against `STRIPE_WEBHOOK_SECRET` before anything is read, and that check is the
whole of the authentication - there is no bearer token to require.

Stripe signs test-mode events with a secret of their own. Those verified by
`STRIPE_TEST_WEBHOOK_SECRET` (optional) apply only to accounts on `stripe_mode`
"test", and live ones only to the rest: a test payment never settles a real bill.

Each event updates one invoice document (found through the `account_id` and
`period` metadata `issue_invoices` stamps on every invoice it creates), then
the account's `billing_status` is recomputed from all of its invoices rather
than nudged. Stripe retries deliveries and does not promise order, so a
handler has to be safe to run twice and safe to run late:

- every write sets a state, none increments one;
- a paid invoice never goes back to open or past due, whatever arrives after;
- invoices without our metadata (raised by hand in the dashboard, say) are
  acknowledged and ignored.
"""

import os
from typing import Any
from typing import Dict
from typing import Optional
from typing import Tuple

import stripe
from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import status

from app import notifications
from app.billing_accounts import INVOICE_OPEN
from app.billing_accounts import INVOICE_PAID
from app.billing_accounts import INVOICE_PAST_DUE
from app.billing_accounts import INVOICE_UNCOLLECTIBLE
from app.billing_accounts import INVOICE_VOID
from app.billing_accounts import BILLING_STATUS_SUSPENDED
from app.billing_accounts import _account_ref
from app.billing_accounts import _invoice_ref
from app.billing_accounts import billing_admin_identities
from app.billing_accounts import is_stripe_test_account
from app.billing_accounts import refresh_billing_status
from app.core import _get_firestore_client
from app.routes.v1.payment_methods import as_dict
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Stripe"])

BILLING_PAGE = {"url": "/studio/billing.html"}

# States an invoice cannot leave. A late `payment_failed` for an invoice that
# has since been paid must not reopen it.
_FINAL = (INVOICE_PAID, INVOICE_VOID)


def _ms(seconds: Optional[int]) -> Optional[int]:
    return int(seconds) * 1000 if seconds else None


def _links(inv: dict) -> Dict[str, Any]:
    return {
        "number": inv.get("number"),
        "hosted_invoice_url": inv.get("hosted_invoice_url"),
        "invoice_pdf": inv.get("invoice_pdf"),
    }


def _on_finalized(inv: dict, current: dict) -> Dict[str, Any]:
    update = _links(inv)
    update["issued_at"] = _ms((inv.get("status_transitions") or {}).get("finalized_at"))
    if current.get("status") not in _FINAL + (INVOICE_PAST_DUE, INVOICE_UNCOLLECTIBLE):
        update["status"] = INVOICE_OPEN
    return update


def _on_paid(inv: dict, current: dict) -> Dict[str, Any]:
    update = _links(inv)
    update["status"] = INVOICE_PAID
    update["paid_at"] = _ms((inv.get("status_transitions") or {}).get("paid_at"))
    update["retries_exhausted"] = False
    return update


def _on_payment_failed(inv: dict, current: dict) -> Dict[str, Any]:
    if current.get("status") in _FINAL:
        return {}
    next_attempt = inv.get("next_payment_attempt")
    return {
        **_links(inv),
        "status": INVOICE_PAST_DUE,
        "attempt_count": inv.get("attempt_count"),
        "next_payment_attempt": _ms(next_attempt),
        # Stripe stops scheduling retries by leaving this empty. That is the
        # moment the account goes from past due to suspended.
        "retries_exhausted": next_attempt is None,
    }


def _on_uncollectible(inv: dict, current: dict) -> Dict[str, Any]:
    if current.get("status") in _FINAL:
        return {}
    return {**_links(inv), "status": INVOICE_UNCOLLECTIBLE}


def _on_voided(inv: dict, current: dict) -> Dict[str, Any]:
    if current.get("status") == INVOICE_PAID:
        return {}
    return {"status": INVOICE_VOID}


HANDLERS = {
    "invoice.finalized": _on_finalized,
    "invoice.paid": _on_paid,
    "invoice.payment_failed": _on_payment_failed,
    "invoice.marked_uncollectible": _on_uncollectible,
    "invoice.voided": _on_voided,
}


def _notify_payment_failed(db, account_id: str, period: str, update: Dict[str, Any]) -> None:
    """Bell every billing admin. One notification per attempt, so a redelivery adds nothing."""
    suspended = update.get("retries_exhausted")
    if suspended:
        title = "Queries are paused: the invoice could not be paid"
        body = (
            "Stripe has stopped retrying this month's invoice. Update the card on "
            "the billing page to pay it and resume queries."
        )
    else:
        title = "A payment failed"
        body = (
            "This month's invoice could not be charged to the card on file. Stripe "
            "will retry it; updating the card now pays it straight away."
        )
    attempt = update.get("attempt_count") or 0
    for identity in billing_admin_identities(db, account_id):
        try:
            notifications.create(
                identity,
                notification_id=f"billing-payment-failed-{account_id}-{period}-{attempt}",
                kind="billing.payment_failed",
                title=title,
                body=body,
                target=BILLING_PAGE,
                severity="action",
            )
        except Exception as exc:  # noqa: BLE001 - a missed bell must not fail the webhook
            logger.warning(f"payment-failed notification to {identity} not written: {exc}")


def apply_invoice_event(
    db, event_type: str, inv: dict, test_mode: bool = False
) -> Optional[str]:
    """Apply one invoice event. Returns the account's resulting billing status, or None if ignored."""
    handler = HANDLERS.get(event_type)
    metadata = inv.get("metadata") or {}
    account_id = metadata.get("account_id")
    period = metadata.get("period")
    if handler is None or not account_id or not period:
        return None

    account = _account_ref(db, account_id).get()
    if is_stripe_test_account(account.to_dict() if account.exists else None) != test_mode:
        logger.warning(
            f"stripe {'test' if test_mode else 'live'} event {event_type} for account "
            f"{account_id} ignored: the account is in the other mode"
        )
        return None

    ref = _invoice_ref(db, account_id, period)
    snap = ref.get()
    if not snap.exists:
        logger.warning(f"stripe event {event_type} for unknown invoice {account_id}/{period}")
        return None
    current = snap.to_dict() or {}
    if current.get("stripe_invoice_id") and current["stripe_invoice_id"] != inv.get("id"):
        # A replaced draft. issue_invoices deletes and re-creates a draft whose
        # total no longer matches; events about the old one are stale.
        return None

    update = handler(inv, current)
    if update:
        ref.update(update)
    status_now = refresh_billing_status(db, account_id)
    if event_type == "invoice.payment_failed" and update:
        _notify_payment_failed(db, account_id, period, update)
    logger.info(
        f"stripe {event_type} for invoice {account_id}/{period}: "
        f"{current.get('status')} -> {update.get('status', current.get('status'))}; account {status_now}"
    )
    return status_now


def _verified_event(payload: bytes, signature: str, live_secret: str) -> Tuple[dict, bool]:
    """`(event, test_mode)`, by which secret signed it. 400 if neither did."""
    test_secret = os.environ.get("STRIPE_TEST_WEBHOOK_SECRET")
    for secret, test_mode in ((live_secret, False), (test_secret, True)):
        if not secret:
            continue
        try:
            return as_dict(stripe.Webhook.construct_event(payload, signature, secret)), test_mode
        except (ValueError, stripe.error.SignatureVerificationError):
            continue
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid signature")


@router.post("/v1/stripe/webhook", status_code=status.HTTP_200_OK, include_in_schema=False)
async def stripe_webhook(request: Request) -> dict:
    secret = os.environ.get("STRIPE_WEBHOOK_SECRET")
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stripe webhooks are not configured (STRIPE_WEBHOOK_SECRET missing)",
        )

    payload = await request.body()
    signature = request.headers.get("stripe-signature", "")
    event, test_mode = _verified_event(payload, signature, secret)
    event_type = event.get("type", "")
    if event_type not in HANDLERS:
        return {"received": True, "handled": False}

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    inv = (event.get("data") or {}).get("object") or {}
    result = apply_invoice_event(db, event_type, inv, test_mode=test_mode)
    if result == BILLING_STATUS_SUSPENDED:
        logger.warning(f"account {(inv.get('metadata') or {}).get('account_id')} suspended for non-payment")
    return {"received": True, "handled": result is not None}

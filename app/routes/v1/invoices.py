"""Invoices, month-to-date spend, and the spending cap.

Invoice documents are written by xb500's `issue_invoices` and kept current by
the Stripe webhook; this module only reads them. An invoice is frozen on issue
- its lines are the record, not a view over `charges_daily` - so what this
returns for a past month never changes after the fact.

Spend documents (`spend/{YYYYMM}`) are written hourly by xb500's `spend_check`
for accounts with a cap. They lag usage by up to two hours: `charges_daily`
refreshes hourly and the check runs hourly after it.
"""

from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel
from pydantic import Field

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _invoice_ref
from app.billing_accounts import _invoices_collection
from app.billing_accounts import _spend_ref
from app.billing_accounts import billing_period
from app.billing_accounts import spend_alerts_still_met
from app.routes.v1.payment_methods import _db
from app.routes.v1.payment_methods import _get_account_or_404
from app.routes.v1.payment_methods import _require_active_member
from app.routes.v1.payment_methods import _require_billing_admin

router = APIRouter(tags=["Invoices"])


class SpendCapRequest(BaseModel):
    """`spend_cap` in pence; null removes the cap."""

    spend_cap: Optional[int] = Field(default=None, gt=0)


def _invoice_summary(period: str, inv: dict) -> dict:
    out = {k: v for k, v in inv.items() if k != "days"}
    out["period"] = period
    return out


@router.get("/v1/accounts/{account_id}/invoices", status_code=status.HTTP_200_OK)
def list_invoices(
    account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> List[dict]:
    """Every invoice, newest first, without the per-day detail."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    invoices = [
        _invoice_summary(snap.id, snap.to_dict() or {})
        for snap in _invoices_collection(db, account_id).stream()
    ]
    return sorted(invoices, key=lambda inv: inv["period"], reverse=True)


@router.get("/v1/accounts/{account_id}/invoices/{period}", status_code=status.HTTP_200_OK)
def get_invoice(
    account_id: str, period: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """One invoice with its per-day lines: the inputs to every charge on it."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    snap = _invoice_ref(db, account_id, period).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invoice not found")
    out = dict(snap.to_dict() or {})
    out["period"] = period
    return out


def _spend_out(period: str, account: dict, spend: dict) -> dict:
    return {
        "period": period,
        "currency": "gbp",
        "spend_cap": account.get("spend_cap"),
        "mtd": int(spend.get("mtd_minor") or 0),
        "computed_at": spend.get("computed_at"),
        "notified": spend.get("notified") or [],
        "cap_reached": account.get("cap_reached_period") == period,
        "billing_status": account.get("billing_status") or "active",
    }


@router.get("/v1/accounts/{account_id}/spend", status_code=status.HTTP_200_OK)
def get_spend(account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """This month's billed spend against the cap, as of the last hourly check."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    period = billing_period()
    snap = _spend_ref(db, account_id, period).get()
    return _spend_out(period, account, snap.to_dict() if snap.exists else {})


@router.put("/v1/accounts/{account_id}/spend-cap", status_code=status.HTTP_200_OK)
def set_spend_cap(
    account_id: str,
    body: SpendCapRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Set, change or remove the monthly spending cap. Billing admins only.

    Takes effect against the spend already recorded this month: lowering the cap
    below it stops queries straight away, raising it above resumes them, and any
    alert the new cap puts back out of reach will be sent again.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _db()
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    period = billing_period()
    spend_ref = _spend_ref(db, account_id, period)
    spend_snap = spend_ref.get()
    spend = spend_snap.to_dict() if spend_snap.exists else {}
    mtd = int(spend.get("mtd_minor") or 0)
    cap = body.spend_cap

    reached = cap is not None and mtd >= cap
    _account_ref(db, account_id).update(
        {"spend_cap": cap, "cap_reached_period": period if reached else None}
    )
    if spend_snap.exists:
        spend_ref.update(
            {"cap_minor": cap, "notified": spend_alerts_still_met(spend.get("notified") or [], mtd, cap)}
        )
        spend = spend_ref.get().to_dict() or {}

    account = _account_ref(db, account_id).get().to_dict() or {}
    return _spend_out(period, account, spend)

"""Tests for `app/routes/v1/stripe_webhook.py`.

Signatures are computed the way Stripe computes them (HMAC-SHA256 over
`{timestamp}.{payload}`), so the real `stripe.Webhook.construct_event` runs.
"""

import hashlib
import hmac
import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.billing_accounts import billing_block_reason
from app.routes.v1.stripe_webhook import apply_invoice_event
from app.routes.v1.stripe_webhook import router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

ACCOUNT_ID = "acct_1"
PERIOD = "202610"
SECRET = "whsec_test"

app = FastAPI()
app.include_router(router)
client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    double = firestore_client_double(fake)
    monkeypatch.setenv("STRIPE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr("app.routes.v1.stripe_webhook._get_firestore_client", double)
    monkeypatch.setattr("app.notifications._get_firestore_client", lambda *a, **k: fake)
    fake.seed(f"billing_accounts/{ACCOUNT_ID}", {"name": "Acme", "plan": "payg", "billing_status": "active"})
    fake.seed(
        f"billing_accounts/{ACCOUNT_ID}/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    fake.seed(
        f"billing_accounts/{ACCOUNT_ID}/members/bob",
        {"identity": "bob", "role": "member", "status": "active"},
    )
    fake.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/{PERIOD}",
        {"status": "draft", "stripe_invoice_id": "in_1", "total_minor": 1234},
    )
    return fake


def _invoice(**fields):
    inv = {
        "id": "in_1",
        "number": "OPX-0001",
        "hosted_invoice_url": "https://invoice.stripe.com/i/x",
        "invoice_pdf": "https://pay.stripe.com/invoice/x/pdf",
        "metadata": {"account_id": ACCOUNT_ID, "period": PERIOD},
        "status_transitions": {"finalized_at": 1700000000, "paid_at": 1700000100},
    }
    inv.update(fields)
    return inv


def _invoice_doc(db):
    return (
        db.collection("billing_accounts").document(ACCOUNT_ID)
        .collection("invoices").document(PERIOD).get().to_dict()
    )


def _account(db):
    return db.collection("billing_accounts").document(ACCOUNT_ID).get().to_dict()


def _bells(db, identity):
    return list(db.collection("notifications").document(identity).collection("items").stream())


def _signed_post(event: dict, secret: str = SECRET):
    payload = json.dumps(event)
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.{payload}".encode(), hashlib.sha256).hexdigest()
    return client.post(
        "/v1/stripe/webhook",
        content=payload,
        headers={"stripe-signature": f"t={ts},v1={sig}", "content-type": "application/json"},
    )


def _event(event_type, inv):
    return {"id": "evt_1", "object": "event", "type": event_type, "data": {"object": inv}}


# --- the route -----------------------------------------------------------


def test_signed_event_is_applied(db):
    resp = _signed_post(_event("invoice.finalized", _invoice()))

    assert resp.status_code == 200
    assert resp.json() == {"received": True, "handled": True}
    doc = _invoice_doc(db)
    assert doc["status"] == "open"
    assert doc["number"] == "OPX-0001"
    assert doc["hosted_invoice_url"].startswith("https://invoice.stripe.com/")
    assert doc["issued_at"] == 1700000000000


def test_bad_signature_is_refused_and_changes_nothing(db):
    resp = _signed_post(_event("invoice.paid", _invoice()), secret="whsec_wrong")

    assert resp.status_code == 400
    assert _invoice_doc(db)["status"] == "draft"


def test_missing_secret_refuses_rather_than_trusting(db, monkeypatch):
    monkeypatch.delenv("STRIPE_WEBHOOK_SECRET")

    assert _signed_post(_event("invoice.paid", _invoice())).status_code == 500


def test_unhandled_event_types_are_acknowledged(db):
    resp = _signed_post(_event("customer.updated", {"id": "cus_1"}))

    assert resp.status_code == 200
    assert resp.json()["handled"] is False


# --- test mode -----------------------------------------------------------

TEST_SECRET = "whsec_test_mode"


@pytest.mark.parametrize(
    "stripe_mode, secret, handled",
    [
        ("test", TEST_SECRET, True),
        ("test", SECRET, False),
        (None, TEST_SECRET, False),
        (None, SECRET, True),
    ],
)
def test_an_event_only_reaches_accounts_in_its_own_mode(
    db, monkeypatch, stripe_mode, secret, handled
):
    monkeypatch.setenv("STRIPE_TEST_WEBHOOK_SECRET", TEST_SECRET)
    db.collection("billing_accounts").document(ACCOUNT_ID).update({"stripe_mode": stripe_mode})

    resp = _signed_post(_event("invoice.paid", _invoice()), secret=secret)

    assert resp.status_code == 200
    assert resp.json()["handled"] is handled
    assert _invoice_doc(db)["status"] == ("paid" if handled else "draft")


def test_test_events_are_refused_when_no_test_secret_is_set(db, monkeypatch):
    monkeypatch.delenv("STRIPE_TEST_WEBHOOK_SECRET", raising=False)

    assert _signed_post(_event("invoice.paid", _invoice()), secret=TEST_SECRET).status_code == 400


# --- the state machine ---------------------------------------------------


def test_failed_payment_with_a_retry_pending_is_past_due_not_blocked(db):
    status = apply_invoice_event(
        db, "invoice.payment_failed", _invoice(attempt_count=1, next_payment_attempt=1700086400)
    )

    assert status == "past_due"
    doc = _invoice_doc(db)
    assert doc["status"] == "past_due"
    assert doc["retries_exhausted"] is False
    assert doc["next_payment_attempt"] == 1700086400000
    assert billing_block_reason(ACCOUNT_ID, _account(db)) is None


def test_exhausted_retries_suspend_the_account_and_block_queries(db):
    status = apply_invoice_event(
        db, "invoice.payment_failed", _invoice(attempt_count=4, next_payment_attempt=None)
    )

    assert status == "suspended"
    assert _account(db)["billing_status"] == "suspended"
    assert billing_block_reason(ACCOUNT_ID, _account(db)) == "payment_failed"


def test_payment_after_failure_restores_the_account(db):
    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=4, next_payment_attempt=None))

    status = apply_invoice_event(db, "invoice.paid", _invoice())

    assert status == "active"
    assert _invoice_doc(db)["status"] == "paid"
    assert _invoice_doc(db)["paid_at"] == 1700000100000
    assert billing_block_reason(ACCOUNT_ID, _account(db)) is None


def test_a_late_failure_does_not_reopen_a_paid_invoice(db):
    apply_invoice_event(db, "invoice.paid", _invoice())

    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=1, next_payment_attempt=None))

    assert _invoice_doc(db)["status"] == "paid"
    assert _account(db)["billing_status"] == "active"


def test_a_late_finalized_does_not_reopen_a_paid_invoice(db):
    apply_invoice_event(db, "invoice.paid", _invoice())

    apply_invoice_event(db, "invoice.finalized", _invoice())

    assert _invoice_doc(db)["status"] == "paid"


def test_uncollectible_suspends(db):
    assert apply_invoice_event(db, "invoice.marked_uncollectible", _invoice()) == "suspended"


def test_voiding_the_failed_invoice_lifts_the_suspension(db):
    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=4, next_payment_attempt=None))

    assert apply_invoice_event(db, "invoice.voided", _invoice()) == "active"


def test_one_bad_month_suspends_even_if_another_is_paid(db):
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/202609",
        {"status": "uncollectible", "stripe_invoice_id": "in_0"},
    )

    assert apply_invoice_event(db, "invoice.paid", _invoice()) == "suspended"


def test_invoices_without_our_metadata_are_ignored(db):
    assert apply_invoice_event(db, "invoice.paid", _invoice(metadata={})) is None
    assert _invoice_doc(db)["status"] == "draft"


def test_events_about_a_replaced_draft_are_ignored(db):
    assert apply_invoice_event(db, "invoice.paid", _invoice(id="in_replaced")) is None
    assert _invoice_doc(db)["status"] == "draft"


# --- notifications -------------------------------------------------------


def test_failed_payment_bells_billing_admins_only(db):
    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=1, next_payment_attempt=1700086400))

    alice = _bells(db, "alice")
    assert len(alice) == 1
    assert alice[0].to_dict()["kind"] == "billing.payment_failed"
    assert alice[0].to_dict()["target"] == {"url": "/studio/billing.html"}
    assert _bells(db, "bob") == []


def test_redelivered_failure_does_not_ring_twice(db):
    event = _invoice(attempt_count=1, next_payment_attempt=1700086400)

    apply_invoice_event(db, "invoice.payment_failed", event)
    apply_invoice_event(db, "invoice.payment_failed", event)

    assert len(_bells(db, "alice")) == 1


def test_each_retry_and_the_suspension_ring_separately(db):
    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=1, next_payment_attempt=1700086400))
    apply_invoice_event(db, "invoice.payment_failed", _invoice(attempt_count=4, next_payment_attempt=None))

    titles = sorted(b.to_dict()["title"] for b in _bells(db, "alice"))
    assert len(titles) == 2
    assert any("paused" in t for t in titles)

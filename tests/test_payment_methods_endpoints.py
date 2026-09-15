"""Tests for `app/routes/v1/payment_methods.py` (BILL-3).

`payment_methods.router` isn't wired into `app/routes/v1/__init__.py` yet -
that wiring is separate work landing in parallel alongside BILL-2's
`accounts.router` (see `tests/test_accounts_endpoints.py`, which established
this pattern first). So these tests mount the router on a small,
self-contained FastAPI app instead of importing `app.main.service`, and fake
out Firestore with the shared `tests/fakes.py::FakeFirestore`.

The Stripe SDK is mocked via `unittest.mock.patch` so no network call ever
reaches Stripe's API.
"""

from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
import stripe as real_stripe
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.payment_methods import router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

ACCOUNT_ID = "acct_1"

app = FastAPI()
app.include_router(router)

client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_test_fake")
    monkeypatch.setattr(
        "app.routes.v1.payment_methods._get_firestore_client",
        firestore_client_double(fake),
    )
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_account(db, account_id=ACCOUNT_ID, payment_method=None):
    db.seed(f"billing_accounts/{account_id}", {"name": "Acme Corp", "status": "active", "payment_method": payment_method})


def _seed_active_member(db, identity, account_id=ACCOUNT_ID, role="member"):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": "active"},
    )


def _seed_pending_member(db, identity, account_id=ACCOUNT_ID, role="member"):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": "pending"},
    )


def _attach_body(pm_id="pm_new", brand="visa", last4="4242"):
    return {"stripe_payment_method_id": pm_id, "brand": brand, "last4": last4}


def _mock_stripe():
    """Patch `app.routes.v1.payment_methods.stripe` with a MagicMock that
    still exposes the real `stripe.error` module, so `except sdk.error.StripeError`
    keeps working against real exception classes."""
    patcher = patch("app.routes.v1.payment_methods.stripe")
    mock_stripe = patcher.start()
    mock_stripe.error = real_stripe.error
    return patcher, mock_stripe


# --- attach ------------------------------------------------------------


def test_attach_replaces_existing(db, as_identity):
    as_identity("alice")
    _seed_account(
        db,
        payment_method={
            "stripe_payment_method_id": "pm_old",
            "brand": "mastercard",
            "last4": "1111",
            "added_at": 1,
        },
    )
    _seed_active_member(db, "alice")

    patcher, mock_stripe = _mock_stripe()
    try:
        mock_stripe.PaymentMethod.retrieve.return_value = MagicMock()
        resp = client.post(
            f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json=_attach_body(pm_id="pm_new")
        )
    finally:
        patcher.stop()

    assert resp.status_code == 200
    body = resp.json()
    assert body["stripe_payment_method_id"] == "pm_new"
    assert body["brand"] == "visa"
    assert body["last4"] == "4242"

    # Old payment method was detached server-side, not left orphaned.
    mock_stripe.PaymentMethod.detach.assert_called_once_with("pm_old")
    mock_stripe.PaymentMethod.retrieve.assert_called_once_with("pm_new")

    stored = db.collection("billing_accounts").document(ACCOUNT_ID).get().to_dict()
    assert stored["payment_method"]["stripe_payment_method_id"] == "pm_new"


def test_attach_rejects_invalid_stripe_token(db, as_identity):
    as_identity("alice")
    _seed_account(db, payment_method=None)
    _seed_active_member(db, "alice")

    patcher, mock_stripe = _mock_stripe()
    try:
        mock_stripe.PaymentMethod.retrieve.side_effect = real_stripe.error.StripeError(
            "no such payment_method"
        )
        resp = client.post(
            f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json=_attach_body(pm_id="pm_bogus")
        )
    finally:
        patcher.stop()

    assert resp.status_code == 400


def test_attach_rejects_non_member(db, as_identity):
    """404, not 403 - matching accounts.py's `get_account` rationale: an
    account another caller belongs to shouldn't be distinguishable from one
    that doesn't exist."""
    as_identity("mallory")
    _seed_account(db, payment_method=None)
    # No member doc seeded for "mallory" at all.

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json=_attach_body())
    assert resp.status_code == 404


def test_attach_rejects_pending_member(db, as_identity):
    as_identity("bob")
    _seed_account(db, payment_method=None)
    _seed_pending_member(db, "bob")

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json=_attach_body())
    assert resp.status_code == 404


def test_attach_404_when_account_missing(db, as_identity):
    as_identity("alice")
    _seed_active_member(db, "alice")
    # Note: account doc itself was never seeded.

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json=_attach_body())
    assert resp.status_code == 404


# --- get -----------------------------------------------------------------


def test_get_returns_current_state(db, as_identity):
    as_identity("alice")
    _seed_account(db, payment_method=None)
    _seed_active_member(db, "alice")

    resp = client.get(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")
    assert resp.status_code == 200
    assert resp.json() is None

    pm = {"stripe_payment_method_id": "pm_1", "brand": "visa", "last4": "4242", "added_at": 1}
    _seed_account(db, payment_method=pm)

    resp = client.get(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")
    assert resp.status_code == 200
    assert resp.json() == pm


# --- detach ----------------------------------------------------------------


def test_detach_clears_payment_method(db, as_identity):
    as_identity("alice")
    _seed_account(
        db,
        payment_method={
            "stripe_payment_method_id": "pm_1",
            "brand": "visa",
            "last4": "4242",
            "added_at": 1,
        },
    )
    _seed_active_member(db, "alice")

    patcher, mock_stripe = _mock_stripe()
    try:
        resp = client.delete(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")
    finally:
        patcher.stop()

    assert resp.status_code == 204
    mock_stripe.PaymentMethod.detach.assert_called_once_with("pm_1")

    stored = db.collection("billing_accounts").document(ACCOUNT_ID).get().to_dict()
    assert stored["payment_method"] is None


def test_detach_is_noop_when_nothing_attached(db, as_identity):
    as_identity("alice")
    _seed_account(db, payment_method=None)
    _seed_active_member(db, "alice")

    resp = client.delete(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")
    assert resp.status_code == 204


# --- payments ----------------------------------------------------------------


def test_payments_rejects_when_nothing_attached(db, as_identity):
    as_identity("alice")
    _seed_account(db, payment_method=None)
    _seed_active_member(db, "alice")

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payments", json={"amount": 1000})
    assert resp.status_code == 400


def test_payments_succeeds_against_attached_method(db, as_identity):
    as_identity("alice")
    _seed_account(
        db,
        payment_method={
            "stripe_payment_method_id": "pm_1",
            "brand": "visa",
            "last4": "4242",
            "added_at": 1,
        },
    )
    _seed_active_member(db, "alice")

    patcher, mock_stripe = _mock_stripe()
    try:
        mock_stripe.PaymentIntent.create.return_value = {
            "id": "pi_123",
            "status": "succeeded",
            "amount": 1000,
            "currency": "usd",
        }
        resp = client.post(
            f"/v1/accounts/{ACCOUNT_ID}/payments",
            json={"amount": 1000, "currency": "usd", "description": "test charge"},
        )
    finally:
        patcher.stop()

    assert resp.status_code == 201
    assert resp.json() == {
        "id": "pi_123",
        "status": "succeeded",
        "amount": 1000,
        "currency": "usd",
    }
    mock_stripe.PaymentIntent.create.assert_called_once_with(
        amount=1000,
        currency="usd",
        payment_method="pm_1",
        description="test charge",
        confirm=True,
        off_session=True,
    )


def test_payments_surfaces_stripe_decline_as_402(db, as_identity):
    as_identity("alice")
    _seed_account(
        db,
        payment_method={
            "stripe_payment_method_id": "pm_1",
            "brand": "visa",
            "last4": "4242",
            "added_at": 1,
        },
    )
    _seed_active_member(db, "alice")

    patcher, mock_stripe = _mock_stripe()
    try:
        mock_stripe.PaymentIntent.create.side_effect = real_stripe.error.CardError(
            "Your card was declined.", param=None, code="card_declined"
        )
        resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payments", json={"amount": 1000})
    finally:
        patcher.stop()

    assert resp.status_code == 402


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

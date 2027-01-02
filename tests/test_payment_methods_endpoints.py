"""Tests for `app/routes/v1/payment_methods.py`: saving a card that can be charged later.

The router is mounted on a small self-contained app, Firestore is the shared
`tests/fakes.py::FakeFirestore`, and Stripe is patched so no call reaches it.
Stripe mocks return plain dicts: the route converts real responses with
`to_dict()`, and a MagicMock would answer that with another MagicMock.
"""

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
CUSTOMER_ID = "cus_1"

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
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity, "sudo_until": 9999999999}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def mock_stripe():
    with patch("app.routes.v1.payment_methods.stripe") as mocked:
        mocked.error = real_stripe.error
        yield mocked


def _account(db, **fields):
    data = {"name": "Acme Corp", "status": "active", "plan": "free", "payment_method": None}
    data.update(fields)
    db.seed(f"billing_accounts/{ACCOUNT_ID}", data)


def _member(db, identity, role="billing_admin", status="active"):
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/members/{identity}",
        {"identity": identity, "role": role, "status": status},
    )


def _stored(db):
    return db.collection("billing_accounts").document(ACCOUNT_ID).get().to_dict()


def _pm(pm_id="pm_new", customer=CUSTOMER_ID, brand="visa", last4="4242"):
    return {"id": pm_id, "customer": customer, "card": {"brand": brand, "last4": last4}}


# --- setup intents -------------------------------------------------------


def test_setup_intent_creates_customer_once(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db)
    _member(db, "alice")
    db.seed("clients/alice/identities/google-1", {"email": "alice@example.com"})
    mock_stripe.Customer.create.return_value = {"id": CUSTOMER_ID}
    mock_stripe.SetupIntent.create.return_value = {"client_secret": "seti_secret"}

    first = client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents")
    second = client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents")

    assert first.status_code == 201
    assert first.json() == {"client_secret": "seti_secret", "customer_id": CUSTOMER_ID}
    assert second.json()["customer_id"] == CUSTOMER_ID
    mock_stripe.Customer.create.assert_called_once_with(
        name="Acme Corp",
        email="alice@example.com",
        metadata={"account_id": ACCOUNT_ID},
        idempotency_key=f"opteryx-customer-{ACCOUNT_ID}",
    )
    assert _stored(db)["stripe_customer_id"] == CUSTOMER_ID
    assert _stored(db)["billing_email"] == "alice@example.com"
    kwargs = mock_stripe.SetupIntent.create.call_args.kwargs
    assert kwargs["customer"] == CUSTOMER_ID
    assert kwargs["usage"] == "off_session"
    assert kwargs["allowed_payment_method_types"] == ["card"]
    assert "payment_method_types" not in kwargs


def test_setup_intent_is_billing_admin_only(db, as_identity, mock_stripe):
    as_identity("bob")
    _account(db)
    _member(db, "bob", role="member")

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents")

    assert resp.status_code == 403
    mock_stripe.Customer.create.assert_not_called()


def test_setup_intent_hides_account_from_non_member(db, as_identity, mock_stripe):
    as_identity("mallory")
    _account(db)

    assert client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents").status_code == 404


def test_setup_intent_refuses_a_service_account(db, as_identity, mock_stripe):
    as_identity("ci-bot")
    _account(db)
    _member(db, "ci-bot", role="service_account")

    assert client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents").status_code == 404


# --- attach --------------------------------------------------------------


def test_attach_needs_a_customer_first(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db)
    _member(db, "alice")

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert resp.status_code == 400
    mock_stripe.PaymentMethod.retrieve.assert_not_called()


def test_attach_refuses_a_card_not_saved_to_this_customer(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, stripe_customer_id=CUSTOMER_ID)
    _member(db, "alice")
    mock_stripe.PaymentMethod.retrieve.return_value = _pm(customer=None)

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert resp.status_code == 400
    assert _stored(db)["payment_method"] is None
    mock_stripe.Customer.modify.assert_not_called()


def test_attach_rejects_invalid_stripe_token(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, stripe_customer_id=CUSTOMER_ID)
    _member(db, "alice")
    mock_stripe.PaymentMethod.retrieve.side_effect = real_stripe.error.StripeError("no such pm")

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_bogus"}
    )

    assert resp.status_code == 400


def test_attach_makes_the_card_the_invoice_default_and_moves_free_to_payg(
    db, as_identity, mock_stripe
):
    as_identity("alice")
    _account(
        db,
        stripe_customer_id=CUSTOMER_ID,
        payment_method={"stripe_payment_method_id": "pm_old", "brand": "mastercard", "last4": "1111"},
    )
    _member(db, "alice")
    mock_stripe.PaymentMethod.retrieve.return_value = _pm()

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods",
        # Display fields from the client are ignored in favour of Stripe's own.
        json={"stripe_payment_method_id": "pm_new", "brand": "amex", "last4": "0000"},
    )

    assert resp.status_code == 200
    assert resp.json()["brand"] == "visa"
    assert resp.json()["last4"] == "4242"
    mock_stripe.Customer.modify.assert_called_once_with(
        CUSTOMER_ID, invoice_settings={"default_payment_method": "pm_new"}
    )
    mock_stripe.PaymentMethod.detach.assert_called_once_with("pm_old")
    stored = _stored(db)
    assert stored["payment_method"]["stripe_payment_method_id"] == "pm_new"
    assert stored["plan"] == "payg"


def test_attach_leaves_a_chosen_plan_alone(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, stripe_customer_id=CUSTOMER_ID, plan="prepaid")
    _member(db, "alice")
    mock_stripe.PaymentMethod.retrieve.return_value = _pm()

    client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert _stored(db)["plan"] == "prepaid"


def test_attach_is_billing_admin_only(db, as_identity, mock_stripe):
    as_identity("bob")
    _account(db, stripe_customer_id=CUSTOMER_ID)
    _member(db, "bob", role="member")

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert resp.status_code == 403


def test_attach_pays_outstanding_invoices_and_lifts_the_suspension(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, stripe_customer_id=CUSTOMER_ID, plan="payg", billing_status="suspended")
    _member(db, "alice")
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/202610",
        {"status": "past_due", "retries_exhausted": True, "stripe_invoice_id": "in_1"},
    )
    db.seed(f"billing_accounts/{ACCOUNT_ID}/invoices/202609", {"status": "paid", "stripe_invoice_id": "in_0"})
    mock_stripe.PaymentMethod.retrieve.return_value = _pm()
    mock_stripe.Invoice.pay.return_value = {"status": "paid", "status_transitions": {"paid_at": 1700000000}}

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert resp.status_code == 200
    mock_stripe.Invoice.pay.assert_called_once_with("in_1", payment_method="pm_new", off_session=True)
    invoice = db.collection("billing_accounts").document(ACCOUNT_ID).collection("invoices").document("202610").get().to_dict()
    assert invoice["status"] == "paid"
    assert invoice["paid_at"] == 1700000000000
    assert _stored(db)["billing_status"] == "active"


def test_attach_still_succeeds_when_the_retry_is_declined(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, stripe_customer_id=CUSTOMER_ID, plan="payg", billing_status="suspended")
    _member(db, "alice")
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/202610",
        {"status": "past_due", "retries_exhausted": True, "stripe_invoice_id": "in_1"},
    )
    mock_stripe.PaymentMethod.retrieve.return_value = _pm()
    mock_stripe.Invoice.pay.side_effect = real_stripe.error.CardError("declined", None, "card_declined")

    resp = client.post(
        f"/v1/accounts/{ACCOUNT_ID}/payment-methods", json={"stripe_payment_method_id": "pm_new"}
    )

    assert resp.status_code == 200
    assert _stored(db)["billing_status"] == "suspended"


# --- get -----------------------------------------------------------------


def test_get_is_open_to_any_member(db, as_identity):
    as_identity("bob")
    pm = {"stripe_payment_method_id": "pm_1", "brand": "visa", "last4": "4242", "added_at": 1}
    _account(db, payment_method=pm)
    _member(db, "bob", role="member")

    resp = client.get(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")

    assert resp.status_code == 200
    assert resp.json() == pm


def test_get_returns_null_without_a_card(db, as_identity):
    as_identity("alice")
    _account(db)
    _member(db, "alice")

    assert client.get(f"/v1/accounts/{ACCOUNT_ID}/payment-methods").json() is None


# --- detach --------------------------------------------------------------


def test_detach_clears_payment_method(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db, payment_method={"stripe_payment_method_id": "pm_1", "brand": "visa", "last4": "4242"})
    _member(db, "alice")

    resp = client.delete(f"/v1/accounts/{ACCOUNT_ID}/payment-methods")

    assert resp.status_code == 204
    mock_stripe.PaymentMethod.detach.assert_called_once_with("pm_1")
    assert _stored(db)["payment_method"] is None


def test_detach_is_noop_when_nothing_attached(db, as_identity, mock_stripe):
    as_identity("alice")
    _account(db)
    _member(db, "alice")

    assert client.delete(f"/v1/accounts/{ACCOUNT_ID}/payment-methods").status_code == 204
    mock_stripe.PaymentMethod.detach.assert_not_called()


def test_detach_is_billing_admin_only(db, as_identity, mock_stripe):
    as_identity("bob")
    _account(db, payment_method={"stripe_payment_method_id": "pm_1", "brand": "visa", "last4": "4242"})
    _member(db, "bob", role="member")

    assert client.delete(f"/v1/accounts/{ACCOUNT_ID}/payment-methods").status_code == 403
    assert _stored(db)["payment_method"] is not None


def test_ad_hoc_payments_route_is_gone(db, as_identity):
    """Any member could charge any amount to the card through it."""
    as_identity("alice")
    _account(db)
    _member(db, "alice")

    resp = client.post(f"/v1/accounts/{ACCOUNT_ID}/payments", json={"amount": 1000})

    assert resp.status_code in (404, 405)


# --- test-mode accounts -----------------------------------------------------


def test_a_test_account_uses_the_test_key_on_every_call(db, as_identity, mock_stripe, monkeypatch):
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk_live_fake")
    monkeypatch.setenv("STRIPE_TEST_SECRET_KEY", "sk_test_fake")
    as_identity("alice")
    _account(
        db,
        stripe_mode="test",
        payment_method={"stripe_payment_method_id": "pm_old", "brand": "visa", "last4": "1111"},
    )
    _member(db, "alice")
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/202610",
        {"status": "past_due", "stripe_invoice_id": "in_1"},
    )
    mock_stripe.Customer.create.return_value = {"id": CUSTOMER_ID}
    mock_stripe.SetupIntent.create.return_value = {"client_secret": "seti_secret"}
    mock_stripe.PaymentMethod.retrieve.return_value = _pm()
    mock_stripe.Invoice.pay.return_value = {"status": "paid"}

    base = f"/v1/accounts/{ACCOUNT_ID}"
    assert client.post(f"{base}/setup-intents").status_code == 201
    attach = client.post(f"{base}/payment-methods", json={"stripe_payment_method_id": "pm_new"})
    assert attach.status_code == 200
    assert client.delete(f"{base}/payment-methods").status_code == 204

    calls = [c for c in mock_stripe.mock_calls if c[0].split(".")[0] != "error"]
    assert {c[0] for c in calls} == {
        "Customer.create",
        "Customer.modify",
        "SetupIntent.create",
        "PaymentMethod.retrieve",
        "PaymentMethod.detach",
        "Invoice.pay",
    }
    assert {c.kwargs.get("api_key") for c in calls} == {"sk_test_fake"}
    # Shared by every request in the process, so a test account must not touch it.
    assert mock_stripe.api_key == "sk_live_fake"


@pytest.mark.parametrize("key", [None, "sk_live_wrong"])
def test_a_test_account_never_falls_back_to_a_live_key(
    db, as_identity, mock_stripe, monkeypatch, key
):
    if key:
        monkeypatch.setenv("STRIPE_TEST_SECRET_KEY", key)
    else:
        monkeypatch.delenv("STRIPE_TEST_SECRET_KEY", raising=False)
    as_identity("alice")
    _account(db, stripe_mode="test", stripe_customer_id=CUSTOMER_ID)
    _member(db, "alice")

    assert client.post(f"/v1/accounts/{ACCOUNT_ID}/setup-intents").status_code == 500
    mock_stripe.SetupIntent.create.assert_not_called()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


# --- sudo mode -------------------------------------------------------------


@pytest.mark.parametrize(
    "method, path, body",
    [
        ("POST", "setup-intents", None),
        ("POST", "payment-methods", {"stripe_payment_method_id": "pm_new"}),
        ("DELETE", "payment-methods", None),
    ],
)
def test_changing_the_card_needs_sudo_mode(db, mock_stripe, method, path, body):
    card = {"stripe_payment_method_id": "pm_old"}
    _account(db, stripe_customer_id=CUSTOMER_ID, payment_method=card)
    _member(db, "alice")
    _member(db, "bob", role="member")
    caller = {"sub": "alice"}
    app.dependency_overrides[require_bearer_token] = lambda: caller
    try:
        resp = client.request(method, f"/v1/accounts/{ACCOUNT_ID}/{path}", json=body)
        caller["sub"] = "bob"
        not_admin = client.request(method, f"/v1/accounts/{ACCOUNT_ID}/{path}", json=body)
    finally:
        app.dependency_overrides.pop(require_bearer_token, None)

    assert resp.status_code == 403
    assert resp.json()["detail"]["error"] == "sudo_required"
    assert resp.json()["detail"]["action"] == "CHANGE_CARD"
    # Someone who may not do it is told so, not asked for a code.
    assert "billing admin" in not_admin.json()["detail"]
    assert _stored(db)["payment_method"] == card
    mock_stripe.PaymentMethod.detach.assert_not_called()
    mock_stripe.SetupIntent.create.assert_not_called()

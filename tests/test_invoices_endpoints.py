"""Tests for `app/routes/v1/invoices.py`: invoice history, spend, and the spending cap."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.billing_accounts import billing_block_reason
from app.billing_accounts import billing_period
from app.routes.v1.invoices import router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

ACCOUNT_ID = "acct_1"

app = FastAPI()
app.include_router(router)
client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(
        "app.routes.v1.payment_methods._get_firestore_client", firestore_client_double(fake)
    )
    fake.seed(f"billing_accounts/{ACCOUNT_ID}", {"name": "Acme", "plan": "payg", "spend_cap": None})
    fake.seed(
        f"billing_accounts/{ACCOUNT_ID}/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    fake.seed(
        f"billing_accounts/{ACCOUNT_ID}/members/bob",
        {"identity": "bob", "role": "member", "status": "active"},
    )
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _account(db):
    return db.collection("billing_accounts").document(ACCOUNT_ID).get().to_dict()


def _spend(db, mtd, notified=()):
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/spend/{billing_period()}",
        {"mtd_minor": mtd, "notified": list(notified), "computed_at": 1},
    )


# --- invoices ------------------------------------------------------------


def test_list_is_newest_first_without_daily_detail(db, as_identity):
    as_identity("bob")
    db.seed(f"billing_accounts/{ACCOUNT_ID}/invoices/202609", {"status": "paid", "total_minor": 100, "days": [{}]})
    db.seed(f"billing_accounts/{ACCOUNT_ID}/invoices/202610", {"status": "open", "total_minor": 200, "days": [{}]})

    resp = client.get(f"/v1/accounts/{ACCOUNT_ID}/invoices")

    assert resp.status_code == 200
    body = resp.json()
    assert [i["period"] for i in body] == ["202610", "202609"]
    assert all("days" not in i for i in body)


def test_one_invoice_carries_its_daily_detail(db, as_identity):
    as_identity("bob")
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}/invoices/202610",
        {"status": "paid", "days": [{"billing_date": "2026-10-01", "cost": 0.12}]},
    )

    body = client.get(f"/v1/accounts/{ACCOUNT_ID}/invoices/202610").json()

    assert body["period"] == "202610"
    assert body["days"][0]["cost"] == 0.12


def test_missing_invoice_is_404(db, as_identity):
    as_identity("bob")
    assert client.get(f"/v1/accounts/{ACCOUNT_ID}/invoices/202601").status_code == 404


def test_invoices_are_hidden_from_non_members(db, as_identity):
    as_identity("mallory")
    assert client.get(f"/v1/accounts/{ACCOUNT_ID}/invoices").status_code == 404


# --- spend ---------------------------------------------------------------


def test_spend_reads_zero_before_the_first_check(db, as_identity):
    as_identity("bob")

    body = client.get(f"/v1/accounts/{ACCOUNT_ID}/spend").json()

    assert body["mtd"] == 0
    assert body["spend_cap"] is None
    assert body["cap_reached"] is False
    assert body["period"] == billing_period()


def test_spend_reports_the_last_check(db, as_identity):
    as_identity("bob")
    _spend(db, 4500, notified=[50])

    body = client.get(f"/v1/accounts/{ACCOUNT_ID}/spend").json()

    assert body["mtd"] == 4500
    assert body["notified"] == [50]


# --- the cap -------------------------------------------------------------


def test_setting_a_cap_is_billing_admin_only(db, as_identity):
    as_identity("bob")

    resp = client.put(f"/v1/accounts/{ACCOUNT_ID}/spend-cap", json={"spend_cap": 5000})

    assert resp.status_code == 403
    assert _account(db)["spend_cap"] is None


def test_cap_must_be_positive(db, as_identity):
    as_identity("alice")

    assert client.put(f"/v1/accounts/{ACCOUNT_ID}/spend-cap", json={"spend_cap": 0}).status_code == 422


def test_a_cap_below_spend_blocks_straight_away(db, as_identity):
    as_identity("alice")
    _spend(db, 6000, notified=[50, 90])

    body = client.put(f"/v1/accounts/{ACCOUNT_ID}/spend-cap", json={"spend_cap": 5000}).json()

    assert body["cap_reached"] is True
    assert billing_block_reason(ACCOUNT_ID, _account(db)) == "spend_cap_reached"


def test_raising_the_cap_unblocks_and_rearms_the_alerts(db, as_identity):
    as_identity("alice")
    _spend(db, 6000, notified=[50, 90, 100])
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}",
        {"name": "Acme", "spend_cap": 5000, "cap_reached_period": billing_period()},
    )

    body = client.put(f"/v1/accounts/{ACCOUNT_ID}/spend-cap", json={"spend_cap": 10000}).json()

    assert body["cap_reached"] is False
    assert body["spend_cap"] == 10000
    # 60% of the new cap: 50% has still been passed, 90% and 100% have not.
    assert body["notified"] == [50]
    assert billing_block_reason(ACCOUNT_ID, _account(db)) is None


def test_removing_the_cap_unblocks(db, as_identity):
    as_identity("alice")
    _spend(db, 6000, notified=[50, 90, 100])
    db.seed(
        f"billing_accounts/{ACCOUNT_ID}",
        {"name": "Acme", "spend_cap": 5000, "cap_reached_period": billing_period()},
    )

    body = client.put(f"/v1/accounts/{ACCOUNT_ID}/spend-cap", json={"spend_cap": None}).json()

    assert body["spend_cap"] is None
    assert body["cap_reached"] is False
    assert body["notified"] == []

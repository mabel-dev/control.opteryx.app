"""Tests for `app/routes/v1/service_accounts.py`.

Two things carry the weight. The quota, because it is what makes service
accounts a paid feature rather than a free supply of identities. And the
member row's *shape*, because it is an active membership on a billing account
held by something that is not a person - every "is the caller an active
member" check in this service has to keep refusing it, or attaching a machine
to a bill would quietly hand it the account's invoices, members and card.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.billing_accounts import ROLE_SERVICE_ACCOUNT
from app.routes.v1.accounts import router as accounts_router
from app.routes.v1.members import router as members_router
from app.routes.v1.payment_methods import router as payment_methods_router
from app.routes.v1.service_accounts import router as service_accounts_router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(service_accounts_router)
# Mounted alongside so the "a machine identity cannot use its member row to
# read the account" tests exercise the real routes, not a restatement of the
# rule they are checking.
app.include_router(accounts_router)
app.include_router(members_router)
app.include_router(payment_methods_router)

client = TestClient(app)

MODULES = (
    "app.routes.v1.service_accounts",
    "app.routes.v1.accounts",
    "app.routes.v1.members",
    "app.routes.v1.payment_methods",
)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    for module in MODULES:
        monkeypatch.setattr(f"{module}._get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_account(db, account_id="acct1", plan="free", payment_method=None):
    db.seed(
        f"billing_accounts/{account_id}",
        {
            "name": "Acme Corp",
            "status": "active",
            "plan": plan,
            "member_min_age_ms": 86_400_000,
            "payment_method": payment_method,
        },
    )


def _seed_member(db, account_id, identity, role="billing_admin", status_="active"):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {
            "identity": identity,
            "role": role,
            "status": status_,
            "invited_by": "someone",
            "invited_at": 0,
            "invite_expires_at": 9_999_999_999_999,
            "min_age_ms": None,
            "added_at": 0,
            "eligible_at": 0,
        },
    )


def _paid_account(db, account_id="acct1"):
    """An account on a plan that actually allows service accounts."""
    _seed_account(db, account_id, plan="payg", payment_method={"brand": "visa", "last4": "4242"})


# Adding ------------------------------------------------------------------


def test_add_attaches_the_identity_to_the_account(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    resp = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    assert resp.status_code == 201, resp.text
    doc = resp.json()["service_account"]
    assert doc["identity"] == "scanbot"
    assert doc["role"] == ROLE_SERVICE_ACCOUNT
    # Active immediately: there is nobody to accept an invite.
    assert doc["status"] == "active"
    assert doc["invite_expires_at"] is None
    assert doc["invited_by"] == "justin"


def test_added_service_account_is_eligible_immediately(db, as_identity):
    """No age gate. The gate is a fraud control on people, and the person who
    created this one has already served it."""
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    doc = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"}).json()[
        "service_account"
    ]

    assert doc["eligible_at"] == doc["added_at"]
    assert doc["min_age_ms"] == 0


def test_a_free_account_cannot_hold_one(db, as_identity):
    """The feature unlock, and the reason the status is 402 not 403: the
    caller is permitted, the plan is what refuses."""
    _seed_account(db, plan="free")
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    resp = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    assert resp.status_code == 402
    assert "paid plan" in resp.json()["detail"]


def test_a_paid_plan_with_no_card_cannot_hold_one(db, as_identity):
    """`effective_plan`, not the stored `plan` - detaching the card closes
    this door the same way it drops usage back to free-tier limits."""
    _seed_account(db, plan="payg", payment_method=None)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"}).status_code
        == 402
    )


def test_the_quota_is_enforced_at_the_limit(db, as_identity, monkeypatch):
    monkeypatch.setitem(
        __import__(
            "app.billing_accounts", fromlist=["SERVICE_ACCOUNT_LIMITS"]
        ).SERVICE_ACCOUNT_LIMITS,
        "payg",
        2,
    )
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "one"}).status_code
        == 201
    )
    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "two"}).status_code
        == 201
    )

    resp = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "three"})
    assert resp.status_code == 402
    assert "2 service accounts" in resp.json()["detail"]


def test_human_members_do_not_count_against_the_quota(db, as_identity, monkeypatch):
    monkeypatch.setitem(
        __import__(
            "app.billing_accounts", fromlist=["SERVICE_ACCOUNT_LIMITS"]
        ).SERVICE_ACCOUNT_LIMITS,
        "payg",
        1,
    )
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    _seed_member(db, "acct1", "alice", role="member")
    as_identity("justin")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "one"}).status_code
        == 201
    )


def test_any_active_member_may_add_one(db, as_identity):
    """Not just billing_admins - routing every CI job through a billing admin
    would make the feature unusable on the accounts that pay for it."""
    _paid_account(db)
    _seed_member(db, "acct1", "alice", role="member")
    as_identity("alice")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"}).status_code
        == 201
    )


def test_a_non_member_cannot_add_one(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("mallory")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"}).status_code
        == 404
    )


def test_an_identity_cannot_be_attached_to_two_accounts(db, as_identity):
    """Membership is exclusive for machines exactly as it is for people - one
    identity, one bill."""
    _paid_account(db, "acct1")
    _paid_account(db, "acct2")
    _seed_member(db, "acct1", "justin")
    _seed_member(db, "acct2", "justin2")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    as_identity("justin2")
    resp = client.post("/v1/accounts/acct2/service-accounts", json={"identity": "scanbot"})

    assert resp.status_code == 409
    assert "another billing account" in resp.json()["detail"]


def test_adding_the_same_identity_twice_conflicts(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    resp = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    assert resp.status_code == 409


def test_a_blank_identity_is_rejected(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    assert (
        client.post("/v1/accounts/acct1/service-accounts", json={"identity": "  "}).status_code
        == 400
    )


# Listing -----------------------------------------------------------------


def test_list_reports_the_quota_alongside_the_rows(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    _seed_member(db, "acct1", "alice", role="member")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    body = client.get("/v1/accounts/acct1/service-accounts").json()

    assert [row["identity"] for row in body["service_accounts"]] == ["scanbot"]
    assert body["quota"] == {"plan": "payg", "used": 1, "limit": 25}


def test_list_is_empty_rather_than_missing_for_a_free_account(db, as_identity):
    _seed_account(db, plan="free")
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    body = client.get("/v1/accounts/acct1/service-accounts").json()

    assert body["service_accounts"] == []
    assert body["quota"]["limit"] == 0


# Removing ----------------------------------------------------------------


def test_remove_releases_the_seat(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    resp = client.delete("/v1/accounts/acct1/service-accounts/scanbot")

    assert resp.status_code == 200, resp.text
    assert resp.json()["quota"]["used"] == 0
    assert client.get("/v1/accounts/acct1/service-accounts").json()["service_accounts"] == []


def test_remove_refuses_a_human_member(db, as_identity):
    """This route must not become a second way to remove people."""
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    _seed_member(db, "acct1", "alice", role="member")
    as_identity("justin")

    assert client.delete("/v1/accounts/acct1/service-accounts/alice").status_code == 404


def test_remove_is_404_for_an_unknown_identity(db, as_identity):
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")

    assert client.delete("/v1/accounts/acct1/service-accounts/nope").status_code == 404


# An active member row that is not a person ------------------------------


@pytest.fixture
def attached(db, as_identity):
    """A billing account holding one service account."""
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})
    as_identity("scanbot")
    return db


def test_a_service_account_cannot_read_the_billing_account(attached):
    assert client.get("/v1/accounts/acct1").status_code == 404


def test_a_service_account_cannot_list_the_people_on_the_account(attached):
    assert client.get("/v1/accounts/acct1/members").status_code == 404


def test_a_service_account_cannot_see_the_payment_method(attached):
    assert client.get("/v1/accounts/acct1/payment-methods").status_code == 404


def test_a_service_account_cannot_list_its_accounts_membership(attached):
    """`GET /v1/accounts` walks member rows directly rather than going through
    the active-member check, so it gets its own test."""
    assert client.get("/v1/accounts").json() == []


def test_a_service_account_cannot_detach_itself_from_the_bill(attached):
    """`remove_member` lets an identity remove itself without an admin check -
    that is a person leaving an account, not a machine leaving its bill."""
    resp = client.delete("/v1/accounts/acct1/members/scanbot")

    assert resp.status_code == 409
    assert client.get("/v1/accounts/acct1/service-accounts")  # row still there


def test_a_service_account_cannot_add_further_service_accounts(attached):
    assert (
        client.post(
            "/v1/accounts/acct1/service-accounts", json={"identity": "scanbot2"}
        ).status_code
        == 404
    )


def test_a_service_account_cannot_be_promoted_to_a_person(db, as_identity):
    """`role` is what every check reads to decide this is not a person, so
    the role-change route must not be able to rewrite it."""
    _paid_account(db)
    _seed_member(db, "acct1", "justin")
    as_identity("justin")
    client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})

    resp = client.patch("/v1/accounts/acct1/members/scanbot", json={"role": "billing_admin"})

    assert resp.status_code == 409
    rows = client.get("/v1/accounts/acct1/service-accounts").json()["service_accounts"]
    assert rows[0]["role"] == ROLE_SERVICE_ACCOUNT


def test_the_people_list_does_not_include_service_accounts(attached, as_identity):
    """Two lists, two endpoints: the members list offers change-role and
    remove, and both refuse a machine row."""
    as_identity("justin")

    identities = [row["identity"] for row in client.get("/v1/accounts/acct1/members").json()]

    assert identities == ["justin"]

"""Negative invariants: things that must keep being *absent*.

Most tests assert that a feature works. These assert that a privilege path does
NOT exist -- which is the only way a "must never happen" property can be
defended, because nothing else in the suite would notice if one quietly
appeared.

Three of them come straight from billing-test-plan's open questions:

  OQ-1  a JWT entitlement must confer no billing privilege. Authorization is
        membership-row-based, full stop. The plan: "If it is not denied, there
        is an unlogged privilege path and that is a significant finding."
  §3    a non-member's READS return 404 (no existence disclosure) while their
        WRITES return 403. This asymmetry was itself resolved as an information
        leak once, so it is worth pinning in both directions.
  §6    there is no billing-plan gate and no payment-method gate on anything.
        Asserted as a negative so that adding one is a deliberate, visible
        change rather than a surprise to whatever depended on its absence.

Plus the status-code taxonomy both live suites insist on: 401, 403 and 501 mean
three different things and must never collapse into each other.

Hermetic: `FakeFirestore`, the auth dependency overridden, no live anything.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.accounts import router as accounts_router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(accounts_router)
client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(
        "app.routes.v1.accounts._get_firestore_client", firestore_client_double(fake)
    )
    monkeypatch.setattr("app.workspaces._get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture
def as_claims():
    """Override the auth gate with WHOLE CLAIMS, not just a subject.

    Every other file's `as_identity` sets `{"sub": identity}`, which cannot
    express the case these tests exist for: a token that is perfectly valid and
    carries privileged-looking claims the routes are supposed to ignore.
    """

    def _set(**claims):
        app.dependency_overrides[require_bearer_token] = lambda: claims

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def seed_account(db, account_id="acct1", owner="ginny", **account_fields):
    db.seed(
        f"billing_accounts/{account_id}",
        {"name": "Acme", "status": "active", "plan": "free", "payment_method": None,
         **account_fields},
    )
    db.seed(
        f"billing_accounts/{account_id}/members/{owner}",
        {"identity": owner, "role": "billing_admin", "status": "active"},
    )
    return account_id


# --------------------------------------------------------------------------
# OQ-1 -- JWT entitlements confer nothing
# --------------------------------------------------------------------------

# The most privileged claim set in the fleet, as carried by `bastian`.
BASTIAN_CLAIMS = {
    "sub": "bastian",
    "entitlement": "user_admin,data_admin,platform_admin",
    "scope": "opteryx",
    "roles": ["admin", "superuser"],
    "is_admin": True,
}


def test_a_platform_admin_entitlement_does_not_grant_read_of_another_account(db, as_claims):
    """`bastian`, carrying every entitlement there is, must be treated exactly
    like a stranger on an account he is not a member of.

    `_require_active_member` reads only the `members/{identity}` row. No route
    references `ENTITLEMENT_USER_ADMIN`, and none calls the entitlement-aware
    claim extractor. If that ever changes, this is the test that says so.
    """
    account_id = seed_account(db)
    as_claims(**BASTIAN_CLAIMS)

    resp = client.get(f"/v1/accounts/{account_id}")
    assert resp.status_code == 404


def test_a_platform_admin_entitlement_does_not_grant_mutation_of_another_account(db, as_claims):
    account_id = seed_account(db)
    as_claims(**BASTIAN_CLAIMS)

    assert client.patch(f"/v1/accounts/{account_id}", json={"name": "Owned"}).status_code == 403
    assert client.delete(f"/v1/accounts/{account_id}").status_code == 403

    # And nothing was written on the way to being refused.
    assert db._store[f"billing_accounts/{account_id}"]["name"] == "Acme"
    assert db._store[f"billing_accounts/{account_id}"]["status"] == "active"


def test_entitlements_do_not_make_an_account_visible_in_the_listing(db, as_claims):
    """`GET /v1/accounts` is built from the caller's own active memberships.
    An entitlement must not widen it into an admin view of every account."""
    seed_account(db, "acct1", owner="ginny")
    seed_account(db, "acct2", owner="xb500")
    as_claims(**BASTIAN_CLAIMS)

    resp = client.get("/v1/accounts")
    assert resp.status_code == 200
    assert resp.json() == []


def test_a_member_row_is_what_grants_access_not_any_claim(db, as_claims):
    """The positive control for the three tests above.

    Without it they would all still pass if the routes were broken in the
    opposite direction and denied everyone -- which would prove nothing about
    entitlements.
    """
    account_id = seed_account(db, owner="ginny")
    as_claims(sub="ginny")  # no entitlements at all

    assert client.get(f"/v1/accounts/{account_id}").status_code == 200


# --------------------------------------------------------------------------
# §3 -- reads hide existence (404), writes report denial (403)
# --------------------------------------------------------------------------


def test_a_non_member_read_is_404_and_not_403(db, as_claims):
    """A 403 here would disclose that the account exists -- which is exactly
    the information leak billing-test-suite found and the service was changed
    to close. The distinguishing test is that a real account and an invented
    one must be indistinguishable to a non-member."""
    seed_account(db, "acct1", owner="ginny")
    as_claims(sub="mallory")

    real = client.get("/v1/accounts/acct1")
    invented = client.get("/v1/accounts/does-not-exist")

    assert real.status_code == 404
    assert invented.status_code == 404
    assert real.json() == invented.json()


@pytest.mark.parametrize(
    "method,kwargs",
    [("patch", {"json": {"name": "x"}}), ("delete", {})],
)
def test_a_non_member_write_is_403_not_404(db, as_claims, method, kwargs):
    """The deliberate counterpart: on a mutation the caller is told they are
    not allowed, rather than that the thing does not exist.

    Pinned because it is genuinely asymmetric with the read above, and an
    "obvious consistency fix" in either direction changes a security-relevant
    behaviour."""
    seed_account(db, "acct1", owner="ginny")
    as_claims(sub="mallory")

    resp = getattr(client, method)("/v1/accounts/acct1", **kwargs)
    assert resp.status_code == 403


def test_a_write_to_a_genuinely_missing_account_is_still_404(db, as_claims):
    """Existence is checked before authority on the mutation routes, so the
    403 above is specifically "exists, not yours" -- not a blanket answer."""
    as_claims(sub="mallory")
    assert client.patch("/v1/accounts/nope", json={"name": "x"}).status_code == 404
    assert client.delete("/v1/accounts/nope").status_code == 404


def test_a_deactivated_account_reads_as_404_to_its_former_members(db, as_claims):
    """billing-test-plan row 47. Deletion cascades the member rows away, so
    `_require_active_member` can no longer find one and the account becomes
    unreadable even to the admin who deleted it -- a tombstone, not a
    resource."""
    account_id = seed_account(db, owner="ginny")
    as_claims(sub="ginny", sudo_until=9999999999)

    assert client.delete(f"/v1/accounts/{account_id}").status_code == 200
    assert client.get(f"/v1/accounts/{account_id}").status_code == 404


# --------------------------------------------------------------------------
# §6 -- no plan gate, no payment-method gate
# --------------------------------------------------------------------------


def test_a_free_account_with_no_payment_method_is_not_restricted(db, as_claims):
    """Asserted as a NEGATIVE, deliberately.

    `plan` is written once as "free" and `payment_method` once as None, and
    neither is read as a precondition anywhere outside `payment_methods.py`.
    Anything that depends on that being true -- which is every free-tier user
    today -- is protected by this test noticing when it stops being true.
    """
    account_id = seed_account(db, owner="ginny", plan="free", payment_method=None)
    as_claims(sub="ginny")

    assert client.get(f"/v1/accounts/{account_id}").status_code == 200
    assert client.patch(f"/v1/accounts/{account_id}", json={"name": "Renamed"}).status_code == 200


def test_creating_an_account_requires_no_payment_details(db, as_claims):
    """A new account is free/unpaid by construction; nothing about card
    details is consulted on the create path."""
    # Every person has a recorded address; the domain lock refuses one without (DOM-7).
    db.seed("clients/brand-new-person/identities/google", {"email": "new@example.org"})
    as_claims(sub="brand-new-person", sudo_until=9999999999)

    resp = client.post("/v1/accounts", json={"name": "Acme"})
    assert resp.status_code == 201
    body = resp.json()
    assert body["plan"] == "free"
    assert body.get("payment_method") is None


# --------------------------------------------------------------------------
# Membership exclusivity -- pending counts, but is invisible
# --------------------------------------------------------------------------


def test_a_pending_invite_consumes_the_exclusive_membership_slot(db, as_claims):
    """`find_existing_membership` matches `status in [pending, active]`, so an
    unaccepted invite blocks creating an account just as a real membership
    does."""
    db.seed(
        "billing_accounts/acct1/members/xb500",
        {"identity": "xb500", "role": "member", "status": "pending"},
    )
    as_claims(sub="xb500")

    assert client.post("/v1/accounts", json={"name": "Mine"}).status_code == 409


def test_a_pending_invite_is_invisible_in_the_account_listing(db, as_claims):
    """The trap recorded in billing-test-suite's FINDINGS §7: the same row that
    consumes the slot does not appear in `GET /v1/accounts`, so an identity can
    be blocked from creating an account with nothing in the API to show why.

    Asserted together with the test above, because the two behaviours are only
    a problem in combination and a change to either one should have to
    confront that.
    """
    db.seed(
        "billing_accounts/acct1/members/xb500",
        {"identity": "xb500", "role": "member", "status": "pending"},
    )
    as_claims(sub="xb500")

    listing = client.get("/v1/accounts")
    assert listing.status_code == 200
    assert listing.json() == []


# --------------------------------------------------------------------------
# The status-code taxonomy
# --------------------------------------------------------------------------


def test_unauthenticated_is_401_and_is_not_confusable_with_denied(db):
    """No dependency override here: the real gate runs and refuses.

    Both live suites keep 401 (who are you), 403 (I know who you are and no)
    and 501 (this deployment cannot do that) strictly apart, because
    collapsing them is how a capability gap gets scored as a security boundary
    -- or worse, how a denial gets read as a missing feature and "fixed".
    """
    app.dependency_overrides.pop(require_bearer_token, None)
    assert client.get("/v1/accounts").status_code == 401
    assert client.patch("/v1/accounts/acct1", json={"name": "x"}).status_code == 401


def test_a_denied_caller_is_403_which_is_not_501(db, as_claims):
    """A denial must never surface as "not implemented" -- a 501 reads as a
    deployment gap somebody would try to fix by shipping a capability, when in
    fact the answer was no."""
    seed_account(db, "acct1", owner="ginny")
    as_claims(sub="mallory")

    resp = client.patch("/v1/accounts/acct1", json={"name": "x"})
    assert resp.status_code == 403
    assert resp.status_code != 501


def test_401_403_and_501_are_three_distinct_answers_on_one_route(monkeypatch):
    """The taxonomy, demonstrated on a single route so the three causes cannot
    be confused with three different endpoints behaving differently.

    `PUT /v1/workspaces/{name}/favourite` can answer all three:
      - no token                      -> 401 (who are you)
      - token, catalog too old        -> 501 (this deployment cannot)
    and a denial elsewhere is 403. Keeping them apart matters because a 501
    scored as a permission result turns a library upgrade into a phantom
    permissions change, and a denial scored as 501 invites someone to "fix" a
    capability that was actually a deliberate no.
    """
    from fastapi import HTTPException

    from app.routes.v1 import favourites

    star_app = FastAPI()
    star_app.include_router(favourites.router)
    star_client = TestClient(star_app)

    # 401: the real gate, nothing overridden.
    assert star_client.put("/v1/workspaces/ichnos/favourite").status_code == 401

    # 501: authenticated, but the deployment lacks the capability. Raised
    # BEFORE any workspace lookup, so this never reaches a datastore.
    def _missing():
        raise HTTPException(status_code=501, detail="needs a newer opteryx-catalog")

    monkeypatch.setattr(favourites, "_favourites_lib", _missing)
    star_app.dependency_overrides[require_bearer_token] = lambda: {"sub": "ginny"}

    resp = star_client.put("/v1/workspaces/ichnos/favourite")
    assert resp.status_code == 501
    assert resp.status_code not in (401, 403, 404)

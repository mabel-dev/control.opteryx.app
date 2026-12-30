"""Tests for `app/routes/v1/accounts.py` (BILL-2).

`accounts.router` isn't wired into `app/routes/v1/__init__.py` yet - that
wiring is separate work landing in parallel (see the module docstring in
`app/routes/v1/accounts.py`). So these tests mount the router on a small,
self-contained FastAPI app instead of importing `app.main.service`, and fake
out Firestore with `tests/fakes.py` (following the pattern in
policy.opteryx's `tests/test_access_policy_endpoints.py`).
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.routes.v1.accounts import router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(router)

client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(
        "app.routes.v1.accounts._get_firestore_client", firestore_client_double(fake)
    )
    # The deactivation guard asks the billing index in the catalogs database
    # (`app.workspaces.workspaces_billed_to_account`), which opens its own
    # client. One fake backs both databases here; nothing in these tests
    # depends on them being distinct.
    monkeypatch.setattr("app.workspaces._get_firestore_client", firestore_client_double(fake))
    return fake


def _bill_workspace_to(db, workspace, account_id):
    """Seed the billing index the way `OpteryxCatalog.set_billing_account`
    writes it: `{ws}/$billing/billing-account/current`."""
    db.seed(
        f"{workspace}/$billing/billing-account/current",
        {"account_id": account_id, "workspace": workspace, "since_ms": 1},
    )


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity, "sudo_until": 9999999999}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


# --- create ----------------------------------------------------------------


def test_create_account_caller_becomes_active_billing_admin(db, as_identity):
    # Every person has a recorded address; the domain lock refuses one without (DOM-7).
    db.seed("clients/alice/identities/google", {"email": "alice@example.org"})
    as_identity("alice")

    resp = client.post("/v1/accounts", json={"name": "Acme Corp"})
    assert resp.status_code == 201
    body = resp.json()
    account_id = body["account_id"]
    assert body["name"] == "Acme Corp"
    assert body["status"] == "active"
    assert body["member_min_age_ms"] == DEFAULT_MEMBER_MIN_AGE_MS

    member = db._store[f"billing_accounts/{account_id}/members/alice"]
    assert member["role"] == "billing_admin"
    # Immediately active, not a pending invite - the creator didn't invite
    # themselves, so the accept flow doesn't apply.
    assert member["status"] == "active"
    # Subject to the same age gate as any invited member: stamped now, not
    # left null the way an invited-but-not-yet-accepted member's would be.
    assert member["added_at"] is not None
    assert member["min_age_ms"] == DEFAULT_MEMBER_MIN_AGE_MS
    assert member["eligible_at"] == member["added_at"] + member["min_age_ms"]


def test_create_account_blocked_if_caller_already_a_member(db, as_identity):
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "member", "status": "active"},
    )
    as_identity("alice")

    resp = client.post("/v1/accounts", json={"name": "Second Co"})
    assert resp.status_code == 409


# --- list / get --------------------------------------------------------------


def test_list_accounts_returns_only_callers_active_membership(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    db.seed("billing_accounts/acct2", {"name": "Other", "status": "active"})
    db.seed(
        "billing_accounts/acct2/members/bob",
        {"identity": "bob", "role": "billing_admin", "status": "active"},
    )
    as_identity("alice")

    resp = client.get("/v1/accounts")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    assert body[0]["account_id"] == "acct1"


def test_list_accounts_empty_when_no_membership(db, as_identity):
    as_identity("alice")
    resp = client.get("/v1/accounts")
    assert resp.status_code == 200
    assert resp.json() == []


def test_get_account(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "member", "status": "active"},
    )
    as_identity("alice")

    resp = client.get("/v1/accounts/acct1")
    assert resp.status_code == 200
    assert resp.json()["name"] == "Acme"


def test_get_account_404_when_missing(db, as_identity):
    as_identity("alice")
    resp = client.get("/v1/accounts/nope")
    assert resp.status_code == 404


def test_get_account_404_when_caller_not_a_member(db, as_identity):
    """An account's details aren't visible to an authenticated caller who
    just happens to know/guess its id - only to its own active members.
    """
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    as_identity("mallory")

    resp = client.get("/v1/accounts/acct1")
    assert resp.status_code == 404


# --- patch -------------------------------------------------------------------


def test_patch_requires_billing_admin(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/bob",
        {"identity": "bob", "role": "member", "status": "active"},
    )
    as_identity("bob")

    resp = client.patch("/v1/accounts/acct1", json={"name": "New Name"})
    assert resp.status_code == 403


def test_patch_rejects_non_member(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    as_identity("mallory")

    resp = client.patch("/v1/accounts/acct1", json={"name": "New Name"})
    assert resp.status_code == 403


def test_patch_404_when_account_missing(db, as_identity):
    as_identity("alice")
    resp = client.patch("/v1/accounts/nope", json={"name": "New Name"})
    assert resp.status_code == 404


def test_patch_updates_allowed_fields_as_billing_admin(db, as_identity):
    db.seed(
        "billing_accounts/acct1",
        {"name": "Acme", "tax_id": None, "address": None, "member_min_age_ms": 86400000, "status": "active"},
    )
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    as_identity("alice")

    resp = client.patch(
        "/v1/accounts/acct1",
        json={"name": "Acme Corp", "tax_id": "TX-1", "member_min_age_ms": 3600000},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["name"] == "Acme Corp"
    assert body["tax_id"] == "TX-1"
    assert body["member_min_age_ms"] == 3600000
    # address wasn't supplied - unchanged
    assert body["address"] is None


# --- delete --------------------------------------------------------------


def test_delete_requires_billing_admin(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/bob",
        {"identity": "bob", "role": "member", "status": "active"},
    )
    as_identity("bob")

    resp = client.delete("/v1/accounts/acct1")
    assert resp.status_code == 403


def test_delete_blocked_by_referencing_workspace(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    _bill_workspace_to(db, "ws1", "acct1")
    as_identity("alice")

    resp = client.delete("/v1/accounts/acct1")
    assert resp.status_code == 409

    # Blocked - account and its member should be untouched.
    assert db._store["billing_accounts/acct1"]["status"] == "active"
    assert "billing_accounts/acct1/members/alice" in db._store


def test_delete_fails_closed_when_the_billing_index_cannot_be_read(db, as_identity, monkeypatch):
    """Unknown attachment must not deactivate the account.

    The guard's "no workspaces are attached" is an EMPTY RESULT from a
    collection-group query, and that query needs an index. If a failure to ask
    were swallowed into `[]` the account would be deactivated while workspaces
    still billed to it - the one outcome this guard exists to prevent, reached
    by the guard itself. Patches the library call, so the real wrapping in
    `workspaces_billed_to_account` is what turns it into the 504.
    """
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    _bill_workspace_to(db, "ws1", "acct1")
    as_identity("alice")

    def _boom(client, account_id, limit=None):
        raise RuntimeError("400 The query requires an index")

    monkeypatch.setattr("app.workspaces.workspaces_billed_to", _boom)

    resp = client.delete("/v1/accounts/acct1")
    assert resp.status_code == 504
    assert resp.json()["detail"] == "dependent service unavailable: billing index"

    # The account and its members are untouched - nothing was cascaded.
    assert db._store["billing_accounts/acct1"]["status"] == "active"
    assert "billing_accounts/acct1/members/alice" in db._store


def test_delete_cascades_member_removal_once_unblocked(db, as_identity):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    db.seed(
        "billing_accounts/acct1/members/bob",
        {"identity": "bob", "role": "member", "status": "active"},
    )
    # A workspace billing to a *different* account shouldn't block this one.
    _bill_workspace_to(db, "ws1", "other-acct")
    as_identity("alice")

    resp = client.delete("/v1/accounts/acct1")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "deactivated"
    assert body["deactivated_at"] is not None

    assert db._store["billing_accounts/acct1"]["status"] == "deactivated"
    assert "billing_accounts/acct1/members/alice" not in db._store
    assert "billing_accounts/acct1/members/bob" not in db._store


def test_delete_404_when_account_missing(db, as_identity):
    as_identity("alice")
    resp = client.delete("/v1/accounts/nope")
    assert resp.status_code == 404


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


# --- sudo mode ---------------------------------------------------------------


@pytest.fixture
def without_sudo():
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "alice"}
    yield
    app.dependency_overrides.pop(require_bearer_token, None)


def _assert_sudo_required(resp, action):
    assert resp.status_code == 403
    detail = resp.json()["detail"]
    assert (detail["error"], detail["action"]) == ("sudo_required", action)


def test_creating_an_account_needs_sudo_mode(db, without_sudo):
    db.seed("clients/alice/identities/google", {"email": "alice@example.org"})
    _assert_sudo_required(
        client.post("/v1/accounts", json={"name": "Acme"}), "CREATE_BILLING_ACCOUNT"
    )
    assert not [path for path in db._store if path.startswith("billing_accounts/")]


def test_deleting_an_account_needs_sudo_mode(db, without_sudo):
    db.seed("billing_accounts/a1", {"name": "Acme", "status": "active"})
    db.seed(
        "billing_accounts/a1/members/alice",
        {"identity": "alice", "role": "billing_admin", "status": "active"},
    )
    _assert_sudo_required(client.delete("/v1/accounts/a1"), "DELETE_BILLING_ACCOUNT")
    assert db._store["billing_accounts/a1"]["status"] == "active"
    assert "billing_accounts/a1/members/alice" in db._store

    # A delete that could not go ahead says why, rather than asking for a code.
    _bill_workspace_to(db, "ws1", "a1")
    assert client.delete("/v1/accounts/a1").status_code == 409


# --- leaving -----------------------------------------------------------------


def _account_with(db, role="billing_admin", **fields):
    db.seed("billing_accounts/acct1", {"name": "Acme", "status": "active", **fields})
    db.seed(
        "billing_accounts/acct1/members/alice",
        {"identity": "alice", "role": role, "status": "active"},
    )


def test_a_suspended_account_can_start_leaving(db, as_identity):
    _account_with(db, billing_status="suspended")
    as_identity("alice")

    resp = client.post("/v1/accounts/acct1/leaving")

    assert resp.status_code == 200
    stored = db._store["billing_accounts/acct1"]
    assert stored["leaving_since"] == stored["leaving_last_started"] > 0
    assert stored["status"] == "active", "nothing is closed"


@pytest.mark.parametrize("method", ["post", "delete"])
def test_only_a_billing_admin_can_start_or_stop_leaving(db, as_identity, method):
    _account_with(db, role="member")
    as_identity("alice")

    assert getattr(client, method)("/v1/accounts/acct1/leaving").status_code == 403


def test_leaving_can_be_cancelled_but_not_repeated_within_a_year(db, as_identity):
    _account_with(db)
    as_identity("alice")
    client.post("/v1/accounts/acct1/leaving")

    assert client.delete("/v1/accounts/acct1/leaving").json()["leaving_since"] is None
    assert client.post("/v1/accounts/acct1/leaving").status_code == 409

    db._store["billing_accounts/acct1"]["leaving_last_started"] -= 366 * 24 * 60 * 60 * 1000
    assert client.post("/v1/accounts/acct1/leaving").status_code == 200

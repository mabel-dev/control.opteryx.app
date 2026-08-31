"""End-to-end tests for the create/update/delete policy endpoints, with
authentication and Firestore both faked out (see tests/fakes.py) so these run
without any live credentials or network access.
"""

import pytest
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.main import service
from tests.fakes_access import FakeFirestore

client = TestClient(service)


@pytest.fixture
def firestores(monkeypatch):
    catalogs = FakeFirestore()
    default_db = FakeFirestore()
    dbs = {"catalogs": catalogs, "(default)": default_db}

    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: dbs[database])
    return dbs


@pytest.fixture
def as_identity():
    def _set(identity, **extra_claims):
        claims = {"sub": identity, **extra_claims}
        service.dependency_overrides[require_bearer_token] = lambda: claims

    yield _set
    service.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def audit_events(monkeypatch):
    """Capture policy-change payloads passed to logger.audit() during a test.

    `app.routes.v1.access.logger` is the same cached logger instance the
    generic AuditMiddleware also logs through (one HTTP-level `logger.audit`
    call per request, alongside any policy-specific one), so this filters
    down to just the `policy.*` events these tests care about. xb500.opteryx's
    log transforms key off this exact shape (`event`, `actor`, `principal`,
    `role`/`pattern`, ...), so tests assert the contract directly rather than
    just "audit was called".
    """
    captured = []

    def _capture(payload):
        if str(payload.get("event", "")).startswith("policy."):
            captured.append(payload)

    monkeypatch.setattr("app.routes.v1.access.logger.audit", _capture)
    return captured


# --- authority is decided by opteryx_access ------------------------------------


def test_authority_matches_case_insensitively_as_the_engine_does(firestores, as_identity):
    """Control ISSUES the grants the engine ENFORCES, so the two must agree about
    what a pattern covers. They did not: this service matched with bare
    `fnmatch`, which is case-sensitive on Linux, while the engine casefolds both
    sides. A differently-cased grant was honoured at query time and ignored here.
    Both now go through `opteryx_access`."""
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "Alice", "role": "owner", "pattern": "Analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={
            "principal": {"identity": "bob"},
            "role": "reader",
            "pattern": "analytics.sales.revenue",
        },
    )
    assert resp.status_code == 201, resp.text


def test_a_wildcard_principal_is_not_an_administrator(firestores, as_identity):
    """A single `*`-principal owner grant would otherwise make EVERY
    authenticated user an administrator of the workspace. The library refuses to
    treat the wildcard as a grantor, which is stricter than the query it
    replaced."""
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/wild",
        {"principal": "*", "role": "owner", "pattern": "analytics.*"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("mallory")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={
            "principal": {"identity": "bob"},
            "role": "reader",
            "pattern": "analytics.sales.revenue",
        },
    )
    assert resp.status_code == 403


# --- create_policy -------------------------------------------------------------


def test_create_policy_success(firestores, as_identity, audit_events):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]

    # alice already owns the whole "analytics" workspace
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    # the dataset alice wants to grant reader access to actually exists
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    # bob is a real, active user
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    assert resp.status_code == 201
    body = resp.json()
    created = catalogs._store[f"analytics/$policies/access/{body['policy']}"]
    assert created["principal"] == "bob"
    assert created["role"] == "reader"
    assert created["pattern"] == "analytics.sales.revenue"

    assert len(audit_events) == 1
    event = audit_events[0]
    assert event["event"] == "policy.created"
    assert event["actor"] == "alice"
    assert event["workspace"] == "analytics"
    assert event["policy_id"] == body["policy"]
    assert event["principal"] == "bob"
    assert event["role"] == "reader"
    assert event["pattern"] == "analytics.sales.revenue"
    assert "timestamp" in event


def test_create_policy_rejects_self_grant(firestores, as_identity):
    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "alice"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 403
    assert "yourself" in resp.json()["detail"]


def test_create_policy_rejects_insufficient_authority(firestores, as_identity):
    firestores["(default)"].seed("auth_clients/bob", {"status": "active"})
    # alice holds no policy at all in this workspace

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 403


def test_create_policy_rejects_nonexistent_user(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    # no user record seeded for "ghost"

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "ghost"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "no user with that name was found"


def test_create_policy_rejects_blocked_user(firestores, as_identity):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/admin", {"status": "reserved"})

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "admin"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert resp.json()["detail"] == "user is currently blocked from receiving new access"


def test_create_policy_rejects_nonexistent_resource(firestores, as_identity):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})
    # no dataset seeded anywhere

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert "does not reference an existing" in resp.json()["detail"]


def test_create_policy_rejects_redundant_grant(firestores, as_identity):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})
    # bob is already OWNER of the whole workspace via a separate grant -- this is
    # the exact scenario from the reported bug: a redundant explicit reader grant
    # on top of a broader owner grant should be blocked.
    catalogs.seed(
        "analytics/$policies/access/bob_owner",
        {"principal": "bob", "role": "owner", "pattern": "analytics.*"},
    )

    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert "already has" in resp.json()["detail"]


def test_create_policy_rejects_reserved_pattern(firestores, as_identity):
    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/public/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "public.*"},
    )
    assert resp.status_code == 422


# --- update_policy ---------------------------------------------------------------


def test_update_policy_rejects_self_modify(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "alice", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice")
    resp = client.put(
        "/v1/access/workspace/analytics/policies/p1",
        json={"role": "owner", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 403
    assert "own access" in resp.json()["detail"]


def test_update_policy_success(firestores, as_identity, audit_events):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice")
    resp = client.put(
        "/v1/access/workspace/analytics/policies/p1",
        json={"role": "writer", "pattern": "analytics.sales.revenue"},
    )

    assert resp.status_code == 200
    updated = catalogs._store["analytics/$policies/access/p1"]
    assert updated["role"] == "writer"

    assert len(audit_events) == 1
    event = audit_events[0]
    assert event["event"] == "policy.updated"
    assert event["actor"] == "alice"
    assert event["workspace"] == "analytics"
    assert event["policy_id"] == "p1"
    assert event["principal"] == "bob"
    assert event["role"] == "writer"
    assert event["pattern"] == "analytics.sales.revenue"
    assert event["previous_role"] == "reader"
    assert event["previous_pattern"] == "analytics.sales.revenue"
    assert "timestamp" in event


# --- delete_policy ---------------------------------------------------------------


def test_delete_policy_rejects_self_revoke(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "alice", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice")
    resp = client.delete("/v1/access/workspace/analytics/policies/p1")
    assert resp.status_code == 403
    assert "own access" in resp.json()["detail"]


def test_delete_policy_success(firestores, as_identity, audit_events):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice")
    resp = client.delete("/v1/access/workspace/analytics/policies/p1")

    assert resp.status_code == 200
    assert "analytics/$policies/access/p1" not in catalogs._store

    assert len(audit_events) == 1
    event = audit_events[0]
    assert event["event"] == "policy.deleted"
    assert event["actor"] == "alice"
    assert event["workspace"] == "analytics"
    assert event["policy_id"] == "p1"
    assert event["principal"] == "bob"
    assert event["previous_role"] == "reader"
    assert event["previous_pattern"] == "analytics.sales.revenue"
    assert "timestamp" in event


# --- create_genesis_policies -----------------------------------------------------


def test_genesis_success(firestores, as_identity, audit_events):
    catalogs = firestores["catalogs"]
    # nothing seeded under analytics/$policies/access -- brand-new workspace
    # but the grantees must be real accounts, as they must be for any grant.
    firestores["(default)"].seed("auth_clients/alice", {"status": "active"})
    firestores["(default)"].seed("auth_clients/bob", {"status": "active"})

    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={
            "grants": [
                {"identity": "alice", "role": "owner"},
                {"identity": "bob", "role": "writer"},
            ]
        },
    )

    assert resp.status_code == 201
    body = resp.json()
    assert len(body["policies"]) == 2

    created = [catalogs._store[f"analytics/$policies/access/{doc_id}"] for doc_id in body["policies"]]
    by_principal = {doc["principal"]: doc for doc in created}
    assert by_principal["alice"]["role"] == "owner"
    assert by_principal["alice"]["pattern"] == "analytics.*"
    assert by_principal["bob"]["role"] == "writer"
    assert by_principal["bob"]["pattern"] == "analytics.*"

    # the caller (the trusted bootstrap service, e.g. billing.opteryx) need not be
    # one of the grantees -- unlike create_policy, self-grant isn't even relevant
    # here since "billing-service" received nothing.
    assert "billing-service" not in by_principal

    assert len(audit_events) == 2
    for event in audit_events:
        assert event["event"] == "policy.created"
        assert event["actor"] == "billing-service"
        assert event["workspace"] == "analytics"
        assert event["pattern"] == "analytics.*"
        assert "timestamp" in event


def test_genesis_allows_caller_as_one_of_the_grantees(firestores, as_identity):
    # The whole point of this endpoint is that it's exempt from create_policy's
    # self-grant restriction -- the caller bootstrapping the workspace is very
    # often also meant to be one of the owners.
    firestores["(default)"].seed("auth_clients/alice", {"status": "active"})
    as_identity("alice")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert resp.status_code == 201


def test_genesis_rejects_a_grantee_that_does_not_exist(firestores, as_identity):
    """A workspace's FIRST owner is the one grant nobody else can fix afterwards,
    so a typo'd or invented identity must not be written in as one. The ordinary
    create path has always checked this; genesis skipped it."""
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "ghost", "role": "owner"}]},
    )
    assert resp.status_code == 400
    assert "no user with that name was found" in resp.json()["detail"]
    # nothing bootstrapped
    assert not any(
        isinstance(doc, dict) and doc.get("principal") == "ghost"
        for doc in firestores["catalogs"]._store.values()
    )


def test_genesis_rejects_a_blocked_grantee(firestores, as_identity):
    firestores["(default)"].seed("auth_clients/frozen", {"status": "reserved"})
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "frozen", "role": "owner"}]},
    )
    assert resp.status_code == 400
    assert "blocked from receiving new access" in resp.json()["detail"]


def test_genesis_writes_nothing_when_a_later_grantee_is_bad(firestores, as_identity):
    """Validation runs over the whole list before any write, so a bad identity
    partway through cannot leave a half-bootstrapped workspace behind."""
    firestores["(default)"].seed("auth_clients/alice", {"status": "active"})
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={
            "grants": [
                {"identity": "alice", "role": "owner"},
                {"identity": "ghost", "role": "writer"},
            ]
        },
    )
    assert resp.status_code == 400
    assert not any(
        isinstance(doc, dict) and doc.get("principal") in ("alice", "ghost")
        for doc in firestores["catalogs"]._store.values()
    )


def test_genesis_rejects_invalid_role(firestores, as_identity):
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "alice", "role": "superuser"}]},
    )
    assert resp.status_code == 400
    assert "invalid role" in resp.json()["detail"]


def test_genesis_rejects_empty_grants_list(firestores, as_identity):
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": []},
    )
    assert resp.status_code == 422


def test_genesis_rejects_reserved_workspace(firestores, as_identity):
    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/public/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert resp.status_code == 400


def test_genesis_rejects_workspace_that_already_has_policies(firestores, as_identity):
    catalogs = firestores["catalogs"]
    # analytics already has at least one policy -- not a brand-new workspace, so
    # genesis must refuse rather than let a second caller mint themselves owner.
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )

    as_identity("mallory")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "mallory", "role": "owner"}]},
    )
    assert resp.status_code == 409
    assert "already has access policies" in resp.json()["detail"]

    # confirm nothing was written for mallory
    assert not any(
        doc.get("principal") == "mallory" for doc in catalogs._store.values() if isinstance(doc, dict)
    )


def test_genesis_no_writes_on_invalid_role_partway_through_list(firestores, as_identity):
    catalogs = firestores["catalogs"]

    as_identity("billing-service")
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={
            "grants": [
                {"identity": "alice", "role": "owner"},
                {"identity": "bob", "role": "not-a-real-role"},
            ]
        },
    )
    assert resp.status_code == 400

    # role validation happens up front, before any writes -- a bad role partway
    # through the list must not leave a partially-bootstrapped workspace behind.
    assert not any(key.startswith("analytics/$policies/access/") for key in catalogs._store)


# --- age gate (POL-1) -------------------------------------------------------------
#
# `billing_eligible_at` (epoch ms) is minted by authenticate.opteryx (AUTH-1) from
# the caller's billing_accounts membership row -- see app.routes.v1.access._check_age_gate.
# `None` (no membership at all -- free plan) is NOT the same as "in the future"
# (a real membership that hasn't cleared the 24h/`member_min_age_ms` gate yet) --
# only the latter is rejected.

_FUTURE_ELIGIBLE_AT = 9_999_999_999_999  # epoch ms, comfortably in the future
_PAST_ELIGIBLE_AT = 1  # epoch ms, 1970 -- comfortably in the past


def test_create_policy_rejects_future_billing_eligible_at(firestores, as_identity):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice", billing_eligible_at=_FUTURE_ELIGIBLE_AT)
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert "billing account membership" in resp.json()["detail"]
    # nothing written
    assert "analytics/$policies/access/bob" not in catalogs._store


def test_create_policy_allows_past_billing_eligible_at(firestores, as_identity):
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice", billing_eligible_at=_PAST_ELIGIBLE_AT)
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 201


def test_create_policy_allows_null_billing_eligible_at(firestores, as_identity):
    """`billing_eligible_at: null` means no billing-account membership at all (free
    plan) -- this is NOT the age gate and must not be rejected by this check."""
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice", billing_eligible_at=None)
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 201


def test_create_policy_allows_missing_billing_eligible_at_claim(firestores, as_identity):
    """An older/different token shape with no `billing_eligible_at` claim at all
    must behave the same as `null`, not as a rejection."""
    catalogs, default_db = firestores["catalogs"], firestores["(default)"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    default_db.seed("auth_clients/bob", {"status": "active"})

    as_identity("alice")  # no billing_eligible_at kwarg at all
    resp = client.post(
        "/v1/access/workspace/analytics/policies",
        json={"principal": {"identity": "bob"}, "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 201


def test_update_policy_rejects_future_billing_eligible_at(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice", billing_eligible_at=_FUTURE_ELIGIBLE_AT)
    resp = client.put(
        "/v1/access/workspace/analytics/policies/p1",
        json={"role": "writer", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 400
    assert "billing account membership" in resp.json()["detail"]
    # nothing changed
    assert catalogs._store["analytics/$policies/access/p1"]["role"] == "reader"


def test_update_policy_allows_past_billing_eligible_at(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice", billing_eligible_at=_PAST_ELIGIBLE_AT)
    resp = client.put(
        "/v1/access/workspace/analytics/policies/p1",
        json={"role": "writer", "pattern": "analytics.sales.revenue"},
    )
    assert resp.status_code == 200


def test_delete_policy_rejects_future_billing_eligible_at(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice", billing_eligible_at=_FUTURE_ELIGIBLE_AT)
    resp = client.delete("/v1/access/workspace/analytics/policies/p1")
    assert resp.status_code == 400
    assert "billing account membership" in resp.json()["detail"]
    # nothing deleted
    assert "analytics/$policies/access/p1" in catalogs._store


def test_delete_policy_allows_past_billing_eligible_at(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/existing",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )

    as_identity("alice", billing_eligible_at=_PAST_ELIGIBLE_AT)
    resp = client.delete("/v1/access/workspace/analytics/policies/p1")
    assert resp.status_code == 200


def test_genesis_rejects_future_billing_eligible_at(firestores, as_identity):
    catalogs = firestores["catalogs"]
    # brand-new workspace, nothing seeded under $policies/access

    as_identity("billing-service", billing_eligible_at=_FUTURE_ELIGIBLE_AT)
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert resp.status_code == 400
    assert "billing account membership" in resp.json()["detail"]
    assert not any(key.startswith("analytics/$policies/access/") for key in catalogs._store)


def test_genesis_allows_past_billing_eligible_at(firestores, as_identity):
    firestores["(default)"].seed("auth_clients/alice", {"status": "active"})
    as_identity("billing-service", billing_eligible_at=_PAST_ELIGIBLE_AT)
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert resp.status_code == 201


def test_genesis_allows_null_billing_eligible_at(firestores, as_identity):
    firestores["(default)"].seed("auth_clients/alice", {"status": "active"})
    as_identity("billing-service", billing_eligible_at=None)
    resp = client.post(
        "/v1/access/workspace/analytics/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert resp.status_code == 201

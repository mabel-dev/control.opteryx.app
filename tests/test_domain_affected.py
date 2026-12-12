"""Affected users: list, grandfather, migrate (DOM-10).

docs/design/domain-locking.md §6.3 and its four constraints. This is the one
part of domain locking that moves people between accounts, so the refusals are
pinned as hard as the moves: who may NOT be migrated, and that nothing else
moves with a person who is.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import domain_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import ROLE_SERVICE_ACCOUNT
from app.routes.v1 import domain_affected
from app.routes.v1 import domains as domains_routes

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(domain_affected.router)
app.include_router(domains_routes.router)
client = TestClient(app)

BASE = "/v1/accounts/acme/domains/acme.com/affected"


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    for module in (
        "app.routes.v1.domain_affected",
        "app.routes.v1.domains",
        "app.routes.v1.domain_join",
    ):
        monkeypatch.setattr(f"{module}._get_firestore_client", firestore_client_double(fake))
    monkeypatch.setattr(
        domain_affected,
        "workspaces_billed_to_account",
        lambda account_id, limit=None: [f"{account_id}_ws"],
    )
    monkeypatch.setattr(
        "app.routes.v1.domain_join.read_catalog_properties",
        lambda name: {"billing-account-id": "acme"},
    )
    return fake


@pytest.fixture
def caller():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def audits(monkeypatch):
    captured = []
    for module in (domain_affected, domain_claims):
        monkeypatch.setattr(module.logger, "audit", captured.append)
    monkeypatch.setattr("app.routes.v1.domain_join.logger.audit", captured.append)
    monkeypatch.setattr("app.routes.v1.access.logger.audit", captured.append, raising=False)
    return captured


def _account(db, account_id, name=None, **fields):
    db.seed(
        f"billing_accounts/{account_id}",
        {
            "name": name or account_id.title(),
            "status": "active",
            "plan": "free",
            "member_min_age_ms": 7,
            **fields,
        },
    )


def _member(db, account_id, identity, role="member", status_="active", **fields):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": status_, "added_at": 100, **fields},
    )


def _person(db, identity, email, confirmed=True, n=0):
    db.seed(f"clients/{identity}/identities/id{n}", {"email": email, "email_confirmed": confirmed})


def _world(db, status_="verified", **claim):
    """Acme holds acme.com. Beta is another account with Acme people in it."""
    _account(db, "acme", "Acme")
    _member(db, "acme", "boss", role="billing_admin")
    db.seed(
        "billing_accounts/acme/domains/acme.com",
        {
            "domain": "acme.com",
            "status": status_,
            "verified": True,
            **domain_claims.claim_defaults(),
            **claim,
        },
    )
    db.seed("verified_domains/acme.com", {"account_id": "acme", "domain": "acme.com"})
    _account(db, "beta", "Beta Ltd")
    _member(db, "beta", "betaboss", role="billing_admin")
    _person(db, "betaboss", "boss@beta.org")


def _row(db, account, identity):
    return db._store.get(f"billing_accounts/{account}/members/{identity}")


def _users(as_):
    return {u["identity"]: u for u in client.get(BASE).json()["users"]}


def _act(identity, action, **body):
    return client.post(f"{BASE}/{identity}", json={"action": action, **body})


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def test_the_listing_names_people_elsewhere_with_an_address_in_the_domain(db, caller):
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "Ginny+x@acme.com")
    _member(db, "beta", "erin")
    _person(db, "erin", "erin@elsewhere.org")
    _person(db, "boss", "boss@acme.com")  # in Acme already: not affected
    caller("boss")

    r = client.get(BASE)
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 1
    assert body["users"] == [
        {
            "identity": "ginny",
            "email": "ginny@acme.com",
            "account_id": "beta",
            "account_name": "Beta Ltd",
            "role": "member",
            "status": "active",
            "added_at": 100,
            "grandfathered": False,
            "migratable": True,
            "blockers": [],
            "leaves_account_empty": False,
        }
    ]


def test_pending_invites_elsewhere_are_affected_too(db, caller):
    _world(db)
    _member(db, "beta", "ginny", status_="pending")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    assert _users(None)["ginny"]["status"] == "pending"


def test_a_row_neither_active_nor_pending_is_not_a_membership(db, caller):
    _world(db)
    _member(db, "beta", "ginny", status_="removed")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    assert _users(None) == {}


def test_service_accounts_are_never_listed(db, caller):
    """§6.3 constraint 3."""
    _world(db)
    _member(db, "beta", "bot", role=ROLE_SERVICE_ACCOUNT)
    _person(db, "bot", "bot@acme.com")
    caller("boss")
    assert _users(None) == {}


def test_a_guest_listed_address_is_not_affected(db, caller):
    _world(db, guest_allowlist=["ginny@acme.com"])
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    assert _users(None) == {}


@pytest.mark.parametrize("allow,expected", [(False, set()), (True, {"ginny"})])
def test_subdomains_follow_the_claim(db, caller, allow, expected):
    _world(db, allow_subdomains=allow)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@eu.acme.com")
    caller("boss")
    assert set(_users(None)) == expected


def test_only_the_claiming_accounts_billing_admin_may_list(db, caller):
    _world(db)
    _member(db, "acme", "plain")
    caller("plain")
    assert client.get(BASE).status_code == 403


@pytest.mark.parametrize("status_", ["pending", "revoked"])
def test_a_claim_that_does_not_enforce_has_no_affected_users(db, caller, status_):
    _world(db, status_=status_)
    caller("boss")
    r = client.get(BASE)
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "claim_not_verified"


# ---------------------------------------------------------------------------
# Blockers (§6.3 constraints 2 and 4, and DOM-8's proof)
# ---------------------------------------------------------------------------


def test_an_unconfirmed_address_blocks_migration(db, caller):
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com", confirmed=False)
    caller("boss")

    ginny = _users(None)["ginny"]
    assert ginny["migratable"] is False
    assert ginny["blockers"] == ["email_not_confirmed"]


def test_the_sole_billing_admin_of_their_account_is_not_migratable(db, caller):
    """Migrating them would strand an account with bills and nobody to pay them."""
    _world(db)
    _account(db, "gamma")
    _member(db, "gamma", "ginny", role="billing_admin")
    _member(db, "gamma", "dave")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    assert _users(None)["ginny"]["blockers"] == ["sole_billing_admin"]


def test_a_billing_admin_with_another_active_admin_beside_them_is_migratable(db, caller):
    _world(db)
    _member(db, "beta", "ginny", role="billing_admin")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    assert _users(None)["ginny"]["migratable"] is True


def test_a_pending_admin_does_not_count_as_another_admin(db, caller):
    _world(db)
    _account(db, "gamma")
    _member(db, "gamma", "ginny", role="billing_admin")
    _member(db, "gamma", "newadmin", role="billing_admin", status_="pending")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    assert "sole_billing_admin" in _users(None)["ginny"]["blockers"]


def test_a_service_account_contact_is_not_migratable(db, caller):
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    db.seed(
        "clients/scanbot", {"type": "service_account", "account_id": "beta", "contact": "ginny"}
    )
    caller("boss")
    assert _users(None)["ginny"]["blockers"] == ["service_account_contact"]


def test_the_last_person_in_an_account_is_reported_with_what_they_would_orphan(db, caller):
    _world(db)
    _account(db, "solo")
    _member(db, "solo", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    ginny = _users(None)["ginny"]
    assert ginny["leaves_account_empty"] is True
    assert ginny["account_workspaces"] == ["solo_ws"]


# ---------------------------------------------------------------------------
# Grandfather
# ---------------------------------------------------------------------------


def test_grandfather_marks_the_row_and_moves_nobody(db, caller, audits):
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    r = _act("ginny", "grandfather")
    assert r.status_code == 200
    assert r.json() == {
        "identity": "ginny",
        "action": "grandfather",
        "from_account_id": "beta",
        "to_account_id": "beta",
    }
    row = _row(db, "beta", "ginny")
    assert row["domain_exempt"] is True
    assert row["domain_exempt_by"] == "boss"
    assert row["status"] == "active"
    assert _row(db, "acme", "ginny") is None
    assert _users(None)["ginny"]["grandfathered"] is True
    [event] = [e for e in audits if e["event"] == "domain.grandfathered"]
    assert event["from_account_id"] == "beta"
    assert event["account_id"] == "acme"


def test_a_grandfathered_pending_invite_can_then_be_accepted(db, caller):
    """What the exemption is for: `check_assignment` honours it (§6.5 step 2)."""
    _world(db)
    _member(db, "beta", "ginny", status_="pending")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")
    _act("ginny", "grandfather")

    decision = domain_claims.check_identity_assignment(
        db, "ginny", "beta", existing_member=_row(db, "beta", "ginny")
    )
    assert decision.allowed


def test_grandfathering_a_blocked_person_is_allowed(db, caller):
    """Leaving someone where they are needs none of migration's preconditions."""
    _world(db)
    _account(db, "gamma")
    _member(db, "gamma", "ginny", role="billing_admin")
    _person(db, "ginny", "ginny@acme.com", confirmed=False)
    caller("boss")
    assert _act("ginny", "grandfather").status_code == 200


def test_an_unaffected_identity_is_404(db, caller):
    _world(db)
    _member(db, "beta", "erin")
    _person(db, "erin", "erin@elsewhere.org")
    caller("boss")
    assert _act("erin", "grandfather").status_code == 404
    assert "domain_exempt" not in _row(db, "beta", "erin")


# ---------------------------------------------------------------------------
# Migrate
# ---------------------------------------------------------------------------


def test_migrate_moves_the_person_and_nothing_else(db, caller, audits):
    _world(db, default_workspaces=["acme_main"])
    _member(db, "beta", "ginny", role="billing_admin")
    _person(db, "ginny", "ginny@acme.com")
    before_beta = db._store["billing_accounts/beta"]
    caller("boss")

    r = _act("ginny", "migrate")
    assert r.status_code == 200
    assert r.json() == {
        "identity": "ginny",
        "action": "migrate",
        "from_account_id": "beta",
        "to_account_id": "acme",
        "workspaces": ["acme_main"],
    }
    assert _row(db, "beta", "ginny") is None
    new = _row(db, "acme", "ginny")
    assert new["status"] == "active"
    assert new["role"] == "member"  # never their old billing_admin
    assert new["migrated_from"] == "beta"
    assert new["eligible_at"] == new["added_at"] + 7
    # §6.3 constraint 1: the old account is untouched.
    assert db._store["billing_accounts/beta"] == before_beta
    assert _row(db, "beta", "betaboss")["status"] == "active"
    [event] = [e for e in audits if e["event"] == "domain.migrated"]
    assert (event["from_account_id"], event["to_account_id"]) == ("beta", "acme")


@pytest.mark.parametrize(
    "setup,blocker",
    [
        pytest.param("unconfirmed", "email_not_confirmed", id="unconfirmed"),
        pytest.param("sole_admin", "sole_billing_admin", id="sole-admin"),
        pytest.param("contact", "service_account_contact", id="contact"),
    ],
)
def test_migrate_refuses_while_a_blocker_holds(db, caller, setup, blocker):
    _world(db)
    account = "beta"
    if setup == "sole_admin":
        account = "gamma"
        _account(db, "gamma")
        _member(db, "gamma", "ginny", role="billing_admin")
    else:
        _member(db, "beta", "ginny")
    if setup == "contact":
        db.seed(
            "clients/scanbot", {"type": "service_account", "account_id": "beta", "contact": "ginny"}
        )
    _person(db, "ginny", "ginny@acme.com", confirmed=setup != "unconfirmed")
    caller("boss")

    r = _act("ginny", "migrate")
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "not_migratable"
    assert r.json()["detail"]["blockers"] == [blocker]
    assert _row(db, account, "ginny") is not None
    assert _row(db, "acme", "ginny") is None


def test_migrate_refuses_any_role_but_member(db, caller):
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    assert _act("ginny", "migrate", role="billing_admin").status_code == 400
    assert _row(db, "acme", "ginny") is None


def test_migrate_refuses_conflicting_claims(db, caller):
    _world(db)
    db.seed(
        "billing_accounts/beta/domains/beta.org",
        {"domain": "beta.org", "status": "verified", **domain_claims.claim_defaults()},
    )
    db.seed("verified_domains/beta.org", {"account_id": "beta", "domain": "beta.org"})
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com", n=0)
    _person(db, "ginny", "ginny@beta.org", n=1)
    caller("boss")

    r = _act("ginny", "migrate")
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "conflicting_claims"
    assert _row(db, "beta", "ginny") is not None


def test_a_membership_that_changed_mid_migration_is_left_alone(db, caller):
    """The old row went between the listing and the commit: the transaction
    re-reads it and writes nothing."""
    _world(db)
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    db.interleave(lambda: db._store.pop("billing_accounts/beta/members/ginny"))
    caller("boss")

    r = _act("ginny", "migrate")
    assert r.status_code == 409
    assert _row(db, "acme", "ginny") is None


def test_migrate_moves_the_idp_binding_with_them(db, caller):
    _world(db)
    db._store["billing_accounts/acme"] = {
        **db._store["billing_accounts/acme"],
        "idp_policy": {"allowed_providers": ["google"]},
    }
    db.seed(
        "auth_clients/ginny", {"status": "active", "idp_bound": True, "idp_bound_account": "beta"}
    )
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    _act("ginny", "migrate")
    assert db._store["auth_clients/ginny"]["idp_bound_account"] == "acme"


def test_migrate_into_an_account_without_a_policy_clears_the_old_binding(db, caller):
    _world(db)
    db.seed(
        "auth_clients/ginny", {"status": "active", "idp_bound": True, "idp_bound_account": "beta"}
    )
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    caller("boss")

    _act("ginny", "migrate")
    assert db._store["auth_clients/ginny"]["idp_bound"] is False


def test_an_unknown_action_is_422(db, caller):
    _world(db)
    caller("boss")
    assert client.post(f"{BASE}/ginny", json={"action": "evict"}).status_code == 422


# ---------------------------------------------------------------------------
# verify reports, and never moves anyone
# ---------------------------------------------------------------------------


def test_verify_reports_affected_users_and_moves_nobody(db, caller, monkeypatch):
    _account(db, "acme", "Acme")
    _member(db, "acme", "boss", role="billing_admin")
    db.seed(
        "billing_accounts/acme/domains/acme.com",
        {
            "domain": "acme.com",
            "status": "pending",
            "verified": False,
            **domain_claims.claim_defaults(),
        },
    )
    _account(db, "beta")
    _member(db, "beta", "betaboss", role="billing_admin")
    _member(db, "beta", "ginny")
    _person(db, "ginny", "ginny@acme.com")
    monkeypatch.setattr(
        domains_routes,
        "_lookup_txt_records",
        lambda name: [domains_routes._verification_token("acme", "acme.com")],
    )
    caller("boss")

    r = client.post("/v1/accounts/acme/domains/acme.com/verify")
    assert r.status_code == 200
    assert r.json()["affected_users"] == {
        "count": 1,
        "sample": [{"identity": "ginny", "email": "ginny@acme.com"}],
    }
    assert _row(db, "beta", "ginny")["status"] == "active"
    assert _row(db, "acme", "ginny") is None


def test_a_failing_report_never_fails_the_verification(db, caller, monkeypatch):
    _account(db, "acme", "Acme")
    _member(db, "acme", "boss", role="billing_admin")
    db.seed(
        "billing_accounts/acme/domains/acme.com",
        {
            "domain": "acme.com",
            "status": "pending",
            "verified": False,
            **domain_claims.claim_defaults(),
        },
    )
    monkeypatch.setattr(
        domains_routes,
        "_lookup_txt_records",
        lambda name: [domains_routes._verification_token("acme", "acme.com")],
    )

    def _boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(domain_affected, "affected_users", _boom)
    caller("boss")

    r = client.post("/v1/accounts/acme/domains/acme.com/verify")
    assert r.status_code == 200
    assert r.json()["affected_users"] is None
    assert db._store["verified_domains/acme.com"]["account_id"] == "acme"

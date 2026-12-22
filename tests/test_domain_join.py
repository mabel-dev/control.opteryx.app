"""Domain auto-join (DOM-8): self-join, create_account's join, and lookup.

docs/design/domain-locking.md §6.1, §10 and §11.5, plus the auto-join half of
§11.7's at-risk split. Assertions are on the store: "joined" means an active
member row in the holding account and NO account created.

The proof of an address is `email_confirmed: true` on the identity record -
the token carries no email. Most tests seed a confirmed address; the ones that
do not are about exactly that.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import domain_claims
from app.auth.deps import require_bearer_token
from app.routes.v1 import accounts
from app.routes.v1 import domain_join

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(accounts.router)
app.include_router(domain_join.router)
client = TestClient(app)

HOLDER = "billing_accounts/acme"


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    for module in ("app.routes.v1.accounts", "app.routes.v1.domain_join", "app.workspaces"):
        monkeypatch.setattr(f"{module}._get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture
def props(monkeypatch):
    """`catalogs/{name}/$properties`, as `read_catalog_properties` returns it."""
    registry = {}
    monkeypatch.setattr(domain_join, "read_catalog_properties", lambda name: registry.get(name))
    return registry


@pytest.fixture
def caller():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity, "sudo_until": 9999999999}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def audits(monkeypatch):
    captured = []
    for module in (domain_claims, domain_join):
        monkeypatch.setattr(module.logger, "audit", captured.append)
    monkeypatch.setattr("app.routes.v1.access.logger.audit", captured.append, raising=False)
    return captured


@pytest.fixture(autouse=True)
def _fresh_rate_limit():
    domain_join._lookup_calls.clear()


def _acme(db, status_="verified", auto_join=True, register=True, **claim):
    db.seed(
        HOLDER, {"name": "Acme", "status": "active", "plan": "free", "member_min_age_ms": 5_000}
    )
    db.seed(
        f"{HOLDER}/members/boss", {"identity": "boss", "role": "billing_admin", "status": "active"}
    )
    db.seed(
        f"{HOLDER}/domains/acme.com",
        {
            "domain": "acme.com",
            "status": status_,
            "verified": status_ in ("verified", "at_risk"),
            **domain_claims.claim_defaults(),
            "auto_join": auto_join,
            **claim,
        },
    )
    if register:
        db.seed("verified_domains/acme.com", {"account_id": "acme", "domain": "acme.com"})


def _person(db, identity="ginny", email="ginny@acme.com", confirmed=True, n=0):
    db.seed(
        f"clients/{identity}/identities/id{n}",
        {"email": email, "provider": "google", "email_confirmed": confirmed},
    )


def _row(db, identity="ginny", account="acme"):
    return db._store.get(f"billing_accounts/{account}/members/{identity}")


def _accounts(db):
    return {p for p in db._store if p.startswith("billing_accounts/") and p.count("/") == 1}


def _events(audits, name):
    return [e for e in audits if e.get("event") == name]


def _self_join():
    return client.post("/v1/domains/self-join")


# ---------------------------------------------------------------------------
# self-join
# ---------------------------------------------------------------------------


def test_self_join_places_a_confirmed_person_in_the_holding_account(db, caller, audits, props):
    _acme(db)
    _person(db)
    caller("ginny")

    r = _self_join()
    assert r.status_code == 200
    assert r.json() == {"account_id": "acme", "role": "member", "workspaces": []}

    row = _row(db)
    assert row["status"] == "active"
    assert row["role"] == "member"
    assert row["invited_by"] == "domain:acme.com"
    assert row["invite_expires_at"] is None
    # The age gate applies exactly as it does to an accepted invite.
    assert row["min_age_ms"] == 5_000
    assert row["eligible_at"] == row["added_at"] + 5_000
    [event] = _events(audits, "domain.auto_joined")
    assert event["account_id"] == "acme"
    assert event["identity"] == "ginny"
    assert event["domain"] == "acme.com"


def test_no_claim_is_204_and_writes_nothing(db, caller, audits):
    _person(db, email="ginny@elsewhere.org")
    caller("ginny")

    r = _self_join()
    assert r.status_code == 204
    assert not [p for p in db._store if "/members/" in p]
    assert audits == []


def test_auto_join_off_is_409_domain_locked_not_204(db, caller, audits):
    """They can neither join nor create their own account: a bare 204 would
    leave them nothing to act on (§6.1 step d). Must not collapse into the
    no-claim answer above."""
    _acme(db, auto_join=False, contact_hint="it@acme.com")
    _person(db)
    caller("ginny")

    r = _self_join()
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "domain_locked"
    assert r.json()["detail"]["contact"] == "it@acme.com"
    assert _row(db) is None
    assert len(_events(audits, "domain.assignment_blocked")) == 1


def test_an_at_risk_claim_suspends_auto_join_but_keeps_the_lock(db, caller):
    """§5's split, both halves through behaviour (§11.7): auto-join refuses, and
    the lock still refuses this person anywhere else."""
    _acme(db, status_="at_risk")
    _person(db)
    caller("ginny")

    assert _self_join().status_code == 409
    assert _row(db) is None
    decision = domain_claims.check_identity_assignment(db, "ginny", "elsewhere")
    assert decision.reason == domain_claims.DomainDenialReason.DOMAIN_LOCKED


def test_an_unconfirmed_address_is_403_and_writes_nothing(db, caller, audits):
    """Without proof of the address, anyone could sign up as `@acme.com` and
    land inside Acme."""
    _acme(db)
    _person(db, confirmed=False)
    caller("ginny")

    r = _self_join()
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "email_not_confirmed"
    assert _row(db) is None
    [event] = _events(audits, "domain.assignment_blocked")
    assert event["reason"] == "email_not_confirmed"


def test_a_missing_confirmation_flag_is_not_a_confirmation(db, caller):
    """The one a refactor to truthiness - or to `is not False` - breaks."""
    _acme(db)
    db.seed("clients/ginny/identities/id0", {"email": "ginny@acme.com", "provider": "google"})
    caller("ginny")
    assert _self_join().status_code == 403


def test_confirming_some_other_address_does_not_prove_this_one(db, caller):
    _acme(db)
    _person(db, email="ginny@acme.com", confirmed=False, n=0)
    _person(db, email="ginny@gmail.com", confirmed=True, n=1)
    caller("ginny")
    assert _self_join().status_code == 403


def test_a_confirmed_subdomain_address_proves_a_wildcard_claim(db, caller, props):
    _acme(db, allow_subdomains=True)
    _person(db, email="ginny@eu.acme.com")
    caller("ginny")
    assert _self_join().status_code == 200


def test_already_a_member_elsewhere_is_409(db, caller):
    _acme(db)
    _person(db)
    db.seed("billing_accounts/other", {"name": "Other", "status": "active"})
    db.seed(
        "billing_accounts/other/members/ginny",
        {"identity": "ginny", "role": "member", "status": "active"},
    )
    caller("ginny")

    assert _self_join().status_code == 409
    assert _row(db) is None


def test_a_second_self_join_does_not_overwrite_the_first(db, caller, props):
    _acme(db)
    _person(db)
    caller("ginny")
    assert _self_join().status_code == 200
    first = dict(_row(db))

    assert _self_join().status_code == 409
    assert _row(db) == first


def test_a_claim_with_any_role_but_member_never_auto_joins(db, caller):
    """§3.1: validated again on the join path, even if one reached the document."""
    _acme(db, default_role="billing_admin")
    _person(db)
    caller("ginny")

    assert _self_join().status_code == 409
    assert _row(db) is None


def test_a_registry_entry_for_a_vanished_account_does_not_join(db, caller):
    _acme(db)
    _person(db)
    db._store.pop(HOLDER)
    caller("ginny")
    assert _self_join().status_code == 409


def test_a_guest_listed_person_is_not_auto_joined(db, caller):
    _acme(db, guest_allowlist=["ginny@acme.com"])
    _person(db)
    caller("ginny")
    assert _self_join().status_code == 204
    assert _row(db) is None


def test_conflicting_claims_are_refused(db, caller):
    _acme(db)
    db.seed("billing_accounts/beta", {"name": "Beta", "status": "active"})
    db.seed(
        "billing_accounts/beta/domains/beta.org",
        {"domain": "beta.org", "status": "verified", **domain_claims.claim_defaults()},
    )
    db.seed("verified_domains/beta.org", {"account_id": "beta", "domain": "beta.org"})
    _person(db, email="ginny@acme.com", n=0)
    _person(db, email="ginny@beta.org", n=1)
    caller("ginny")

    r = _self_join()
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "conflicting_claims"


def test_unreadable_claims_are_504(db, caller, monkeypatch):
    _acme(db)
    _person(db)

    def _down(db_, domain):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(domain_claims, "find_lock", _down)
    caller("ginny")
    assert _self_join().status_code == 504
    assert _row(db) is None


def test_a_policy_bound_account_stamps_idp_bound(db, caller, props):
    _acme(db)
    db._store[HOLDER] = {**db._store[HOLDER], "idp_policy": {"allowed_providers": ["google"]}}
    db.seed("auth_clients/ginny", {"status": "active"})
    _person(db)
    caller("ginny")

    assert _self_join().status_code == 200
    assert db._store["auth_clients/ginny"]["idp_bound"] is True
    assert db._store["auth_clients/ginny"]["idp_bound_account"] == "acme"


# ---------------------------------------------------------------------------
# Default workspaces
# ---------------------------------------------------------------------------


def _grants(db, workspace):
    prefix = f"{workspace}/$policies/access/"
    return [d for p, d in db._store.items() if p.startswith(prefix)]


def test_default_workspaces_are_granted_reader(db, caller, props, audits):
    _acme(db, default_workspaces=["acme_analytics"])
    props["acme_analytics"] = {"billing-account-id": "acme"}
    _person(db)
    caller("ginny")

    assert _self_join().json()["workspaces"] == ["acme_analytics"]
    [grant] = _grants(db, "acme_analytics")
    assert grant["principal"] == "ginny"
    assert grant["role"] == "reader"
    assert grant["pattern"] == "acme_analytics.*"
    assert grant["updated_by"] == "domain:acme.com"


@pytest.mark.parametrize(
    "properties,reason",
    [
        pytest.param(None, "missing", id="missing"),
        pytest.param(
            {"billing-account-id": "someone-else"}, "not_this_accounts_workspace", id="foreign"
        ),
        pytest.param(
            {"billing-account-id": "acme", "reserved": True}, "unavailable", id="reserved"
        ),
        pytest.param(
            {"billing-account-id": "acme", "deleted-at-ms": 1}, "unavailable", id="deleted"
        ),
    ],
)
def test_a_workspace_that_is_not_this_accounts_grants_nothing_and_the_join_stands(
    db, caller, props, audits, properties, reason
):
    _acme(db, default_workspaces=["ws"])
    if properties is not None:
        props["ws"] = properties
    _person(db)
    caller("ginny")

    r = _self_join()
    assert r.status_code == 200
    assert r.json()["workspaces"] == []
    assert _grants(db, "ws") == []
    assert _row(db)["status"] == "active"
    [skipped] = _events(audits, "domain.workspace_skipped")
    assert skipped["reason"] == reason
    assert skipped["workspace"] == "ws"


def test_an_unreadable_workspace_is_skipped_not_fatal(db, caller, monkeypatch, audits):
    _acme(db, default_workspaces=["ws", "good"])

    def _props(name):
        if name == "ws":
            raise RuntimeError("down")
        return {"billing-account-id": "acme"}

    monkeypatch.setattr(domain_join, "read_catalog_properties", _props)
    _person(db)
    caller("ginny")

    assert _self_join().json()["workspaces"] == ["good"]
    assert [e["reason"] for e in _events(audits, "domain.workspace_skipped")] == ["unreadable"]


# ---------------------------------------------------------------------------
# create_account: the second trigger (§6.1)
# ---------------------------------------------------------------------------


def test_create_account_joins_instead_of_creating(db, caller, props):
    """200, not 201, naming the account they are now in - and no account
    created. The assertion that distinguishes "joined" from "created something
    and joined" (§11.4)."""
    _acme(db)
    _person(db)
    before = _accounts(db)
    caller("ginny")

    r = client.post("/v1/accounts", json={"name": "Ginny's own"})
    assert r.status_code == 200
    assert r.json()["account_id"] == "acme"
    assert r.json()["name"] == "Acme"
    assert _accounts(db) == before
    assert _row(db)["status"] == "active"


def test_create_account_with_auto_join_off_is_still_409_and_creates_nothing(db, caller):
    _acme(db, auto_join=False)
    _person(db)
    before = _accounts(db)
    caller("ginny")

    r = client.post("/v1/accounts", json={"name": "x"})
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "domain_locked"
    assert _accounts(db) == before


def test_create_account_unconfirmed_is_403_and_creates_nothing(db, caller):
    _acme(db)
    _person(db, confirmed=False)
    before = _accounts(db)
    caller("ginny")

    assert client.post("/v1/accounts", json={"name": "x"}).status_code == 403
    assert _accounts(db) == before


def test_create_account_with_no_lock_still_creates(db, caller):
    _person(db, email="ginny@elsewhere.org")
    caller("ginny")
    assert client.post("/v1/accounts", json={"name": "x"}).status_code == 201


# ---------------------------------------------------------------------------
# lookup
# ---------------------------------------------------------------------------


def _lookup(email):
    return client.get("/v1/domains/lookup", params={"email": email})


def test_lookup_of_an_unmanaged_domain(db, caller):
    caller("someone")
    assert _lookup("x@elsewhere.org").json() == {
        "locked": False,
        "auto_join": False,
        "same_account": False,
    }


def test_lookup_of_a_managed_domain_names_no_account(db, caller):
    _acme(db)
    caller("someone")
    r = _lookup("Ginny+x@ACME.com")
    assert r.json() == {"locked": True, "auto_join": True, "same_account": False}
    assert "acme" not in r.text.replace("acme.com", "")


def test_lookup_reports_auto_join_off_while_at_risk(db, caller):
    _acme(db, status_="at_risk")
    caller("someone")
    assert _lookup("x@acme.com").json()["auto_join"] is False


def test_lookup_knows_the_callers_own_account(db, caller):
    _acme(db)
    caller("boss")
    assert _lookup("x@acme.com").json()["same_account"] is True


def test_lookup_treats_a_guest_as_unlocked(db, caller):
    _acme(db, guest_allowlist=["contractor@acme.com"])
    caller("someone")
    assert _lookup("contractor@acme.com").json()["locked"] is False


def test_lookup_refuses_a_non_address(db, caller):
    caller("someone")
    assert _lookup("not-an-email").status_code == 400


def test_lookup_is_rate_limited(db, caller):
    caller("someone")
    for _ in range(domain_join.LOOKUP_RATE_LIMIT):
        assert _lookup("x@elsewhere.org").status_code == 200
    r = _lookup("x@elsewhere.org")
    assert r.status_code == 429
    assert "Retry-After" in r.headers


def test_a_join_racing_another_write_never_overwrites_the_row(db, caller, monkeypatch):
    """The membership check passed, then a row appeared before the write (§8.6).
    `create` refuses; a `set` would silently replace it."""
    _acme(db)
    _person(db)
    db.seed(f"{HOLDER}/members/ginny", {"identity": "ginny", "role": "billing_admin", "status": "pending"})
    monkeypatch.setattr(domain_join, "find_existing_membership", lambda db_, identity: None)
    caller("ginny")

    assert _self_join().status_code == 409
    assert _row(db) == {"identity": "ginny", "role": "billing_admin", "status": "pending"}


def test_a_confirmed_address_must_be_in_the_domain_that_decides_the_join(db, caller):
    """Acme holds two domains; the join's policy comes from the one that locked
    the first address. Confirming an address in the OTHER domain proves nothing
    about this one - its auto_join may well be off."""
    _acme(db)
    db.seed(
        f"{HOLDER}/domains/acme.co.uk",
        {"domain": "acme.co.uk", "status": "verified", **domain_claims.claim_defaults()},
    )
    db.seed("verified_domains/acme.co.uk", {"account_id": "acme", "domain": "acme.co.uk"})
    _person(db, email="ginny@acme.com", confirmed=False, n=0)
    _person(db, email="ginny@acme.co.uk", confirmed=True, n=1)
    caller("ginny")

    assert _self_join().status_code == 403


# ---------------------------------------------------------------------------
# GET /v1/domains/me - where the caller stands
# ---------------------------------------------------------------------------


def _me():
    r = client.get("/v1/domains/me")
    assert r.status_code == 200, r.text
    return r.json()


def test_me_with_no_managed_domain(db, caller):
    _person(db, email="ginny@elsewhere.org")
    caller("ginny")
    assert _me() == {
        "state": "unmanaged",
        "domain": None,
        "email": None,
        "contact": None,
        "member": False,
        "same_account": False,
    }


def test_me_joinable_never_names_the_account(db, caller):
    _acme(db, contact_hint="it@acme.com")
    _person(db)
    caller("ginny")
    me = _me()
    assert me == {
        "state": "joinable",
        "domain": "acme.com",
        "email": None,
        "contact": "it@acme.com",
        "member": False,
        "same_account": False,
    }
    assert _row(db) is None  # a read; joining is self-join's


def test_me_asks_for_the_unconfirmed_address_in_the_domain(db, caller):
    _acme(db)
    _person(db, email="ginny@elsewhere.org", confirmed=False, n=0)
    _person(db, email="Ginny@acme.com", confirmed=False, n=1)
    caller("ginny")
    me = _me()
    assert (me["state"], me["email"]) == ("confirm_email", "Ginny@acme.com")


def test_a_confirmed_address_elsewhere_does_not_make_you_joinable(db, caller):
    _acme(db)
    _person(db, email="ginny@elsewhere.org", confirmed=True, n=0)
    _person(db, email="ginny@acme.com", confirmed=False, n=1)
    caller("ginny")
    assert _me()["state"] == "confirm_email"


@pytest.mark.parametrize(
    "setup",
    [
        pytest.param({"auto_join": False}, id="auto-join-off"),
        pytest.param({"status_": "at_risk"}, id="at-risk-pauses-it"),
        pytest.param({"default_role": "billing_admin"}, id="bad-role"),
    ],
)
def test_me_invite_only(db, caller, setup):
    _acme(db, **setup)
    _person(db)
    caller("ginny")
    me = _me()
    assert (me["state"], me["domain"], me["email"]) == ("invite_only", "acme.com", None)


def test_me_says_when_you_already_belong_to_the_holder(db, caller):
    _acme(db)
    db.seed(f"{HOLDER}/members/ginny", {"identity": "ginny", "role": "member", "status": "active"})
    _person(db)
    caller("ginny")
    me = _me()
    assert (me["member"], me["same_account"]) == (True, True)


def test_me_says_when_you_belong_elsewhere(db, caller):
    _acme(db)
    db.seed("billing_accounts/beta", {"name": "Beta", "status": "active"})
    db.seed("billing_accounts/beta/members/ginny", {"identity": "ginny", "role": "member", "status": "active"})
    _person(db)
    caller("ginny")
    me = _me()
    assert (me["member"], me["same_account"]) == (True, False)


def test_me_conflicting_claims(db, caller):
    _acme(db)
    db.seed("billing_accounts/beta", {"name": "Beta", "status": "active"})
    db.seed(
        "billing_accounts/beta/domains/beta.org",
        {"domain": "beta.org", "status": "verified", "verified": True, **domain_claims.claim_defaults()},
    )
    db.seed("verified_domains/beta.org", {"account_id": "beta", "domain": "beta.org"})
    _person(db, email="ginny@acme.com", n=0)
    _person(db, email="ginny@beta.org", n=1)
    caller("ginny")
    me = _me()
    assert me["state"] == "conflicting_claims"
    assert me["domain"] is None


def test_me_with_no_address_on_record(db, caller):
    caller("ginny")
    assert _me()["state"] == "email_unusable"


def test_me_is_504_when_the_answer_cannot_be_read(db, caller, monkeypatch):
    _acme(db)
    _person(db)

    def _boom(*a, **k):
        raise RuntimeError("down")

    monkeypatch.setattr(domain_claims, "identity_emails", _boom)
    caller("ginny")
    r = client.get("/v1/domains/me")
    assert r.status_code == 504
    assert r.json()["detail"]["error"] == "claim_unavailable"


def test_me_offers_an_address_in_the_domain_it_names(db, caller):
    """The holder has two domains. The address to confirm is one in the domain
    the answer names - confirming one in the other would not make you joinable
    by this answer's lights."""
    _acme(db)
    db.seed(
        f"{HOLDER}/domains/acme.co.uk",
        {"domain": "acme.co.uk", "status": "verified", "verified": True, **domain_claims.claim_defaults(), "auto_join": True},
    )
    db.seed("verified_domains/acme.co.uk", {"account_id": "acme", "domain": "acme.co.uk"})
    _person(db, email="ginny@acme.com", confirmed=False, n=0)
    _person(db, email="ginny@acme.co.uk", confirmed=False, n=1)
    caller("ginny")
    me = _me()
    assert me["state"] == "confirm_email"
    assert me["email"].partition("@")[2] == me["domain"]

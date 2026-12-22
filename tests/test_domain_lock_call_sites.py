"""The domain lock at every membership write (DOM-7).

docs/design/domain-locking.md §6.5 and §11.4. One test per call site and
direction, so a removed check fails a test named for it, plus §11.8's structural
invariant: every route that writes a person's member row calls the lock.

Assertions are on the store, not only the status code: a 409 that still wrote
the account, or the member row, is the bug these exist to catch.
"""

import ast
import pathlib
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import domain_claims
from app.auth.deps import require_bearer_token
from app.routes.v1 import accounts
from app.routes.v1 import members
from app.routes.v1 import service_accounts
from app.routes.v1 import workspaces

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
for module in (accounts, members, service_accounts, workspaces):
    app.include_router(module.router)
client = TestClient(app)

AUTH = {"Authorization": "Bearer t"}


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    for module in (
        "app.routes.v1.accounts",
        "app.routes.v1.members",
        "app.routes.v1.service_accounts",
        "app.routes.v1.workspaces",
        "app.workspaces",
    ):
        monkeypatch.setattr(f"{module}._get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture(autouse=True)
def no_bells(monkeypatch):
    """Invites and accepts touch the notifications database; not under test here."""
    monkeypatch.setattr(members.notifications, "create", lambda *a, **k: {})
    monkeypatch.setattr(members.notifications, "dismiss", lambda *a, **k: True)


@pytest.fixture
def caller():
    def _set(identity, **claims):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity, "sudo_until": 9999999999, **claims}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def audits(monkeypatch):
    captured = []
    monkeypatch.setattr(domain_claims.logger, "audit", captured.append)
    return captured


@pytest.fixture
def invite_email():
    response = MagicMock(status_code=202, text="ok")
    with patch("app.routes.v1.members.requests.post", return_value=response) as sent:
        yield sent


@pytest.fixture
def catalog(monkeypatch):
    """The catalog store `create_workspace` writes first, and the genesis call it
    makes last - both recorded, neither real."""
    provisioned = []
    genesis = MagicMock()
    monkeypatch.setattr(workspaces, "read_catalog_properties", lambda name: None)
    monkeypatch.setattr(workspaces, "read_binding_kind", lambda name: None)
    monkeypatch.setattr(
        workspaces,
        "provision_catalog_namespace",
        lambda name, account, author: provisioned.append(name) or {},
    )
    monkeypatch.setattr(workspaces, "create_genesis_policies", genesis)
    return {"provisioned": provisioned, "genesis": genesis}


def _account(db, account_id, *admins, **fields):
    db.seed(
        f"billing_accounts/{account_id}",
        {"name": account_id, "status": "active", "plan": "free", "member_min_age_ms": 0, **fields},
    )
    for admin in admins:
        _member(db, account_id, admin, role="billing_admin")


def _member(db, account_id, identity, role="member", status_="active", **fields):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {
            "identity": identity,
            "role": role,
            "status": status_,
            "invited_by": "someone",
            "invite_expires_at": 9_999_999_999_999,
            **fields,
        },
    )


def _person(db, identity, *emails):
    for i, email in enumerate(emails):
        db.seed(f"clients/{identity}/identities/id{i}", {"email": email, "provider": "google"})


def _lock(db, domain="customer.com", holder="holder", **claim):
    db.seed(
        f"billing_accounts/{holder}/domains/{domain}",
        {
            "domain": domain,
            "status": "verified",
            "verified": True,
            **domain_claims.claim_defaults(),
            **claim,
        },
    )
    db.seed(
        f"verified_domains/{domain}", {"account_id": holder, "domain": domain, "verified_at": 1}
    )


def _accounts_in(db):
    return {p for p in db._store if p.startswith("billing_accounts/") and p.count("/") == 1}


def _blocked(audits):
    return [e for e in audits if e.get("event") == "domain.assignment_blocked"]


# ---------------------------------------------------------------------------
# create_account
# ---------------------------------------------------------------------------


def test_create_account_by_a_locked_user_is_refused_and_writes_nothing(db, caller, audits):
    _account(db, "holder", "boss")
    _lock(db, contact_hint="it-help@customer.com")
    _person(db, "ginny", "ginny@customer.com")
    before = _accounts_in(db)
    caller("ginny")

    r = client.post("/v1/accounts", json={"name": "Ginny's"})
    assert r.status_code == 409
    assert r.json()["detail"] == {
        "error": "domain_locked",
        "message": (
            "Accounts for customer.com are managed by your organisation. "
            "Ask an administrator to invite you."
        ),
        "contact": "it-help@customer.com",
    }
    assert _accounts_in(db) == before
    assert not [p for p in db._store if p.endswith("/members/ginny")]
    [event] = _blocked(audits)
    assert event["holding_account_id"] == "holder"
    assert event["identity"] == "ginny"


def test_the_refusal_has_no_contact_key_when_the_holder_set_none(db, caller):
    _account(db, "holder", "boss")
    _lock(db)
    _person(db, "ginny", "ginny@customer.com")
    caller("ginny")

    detail = client.post("/v1/accounts", json={"name": "x"}).json()["detail"]
    assert "contact" not in detail
    assert "holder" not in repr(detail)


def test_create_account_counts_the_tokens_email(db, caller):
    _account(db, "holder", "boss")
    _lock(db)
    _person(db, "ginny", "ginny@gmail.com")
    caller("ginny", email="ginny@customer.com")

    assert client.post("/v1/accounts", json={"name": "x"}).status_code == 409


def test_create_account_ignores_a_token_email_marked_unverified(db, caller):
    _account(db, "holder", "boss")
    _lock(db)
    _person(db, "ginny", "ginny@gmail.com")
    caller("ginny", email="ginny@customer.com", email_verified=False)

    assert client.post("/v1/accounts", json={"name": "x"}).status_code == 201


def test_create_account_by_an_unlocked_user_is_unchanged(db, caller, audits):
    _lock(db)
    _person(db, "ginny", "ginny@elsewhere.org")
    caller("ginny")

    assert client.post("/v1/accounts", json={"name": "x"}).status_code == 201
    assert audits == []


def test_create_account_with_no_email_at_all_is_refused(db, caller):
    """Fail closed (§6.5 step 1). An identity whose address cannot be read must
    not slip past the lock for that reason."""
    caller("ghost")
    r = client.post("/v1/accounts", json={"name": "x"})
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "email_unusable"
    assert _accounts_in(db) == set()


def test_create_account_when_claims_cannot_be_read_is_504_and_writes_nothing(
    db, caller, monkeypatch
):
    _person(db, "ginny", "ginny@customer.com")

    def _down(db_, domain):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(domain_claims, "find_lock", _down)
    caller("ginny")

    r = client.post("/v1/accounts", json={"name": "x"})
    assert r.status_code == 504
    assert r.json()["detail"]["error"] == "claim_unavailable"
    assert _accounts_in(db) == set()


def test_unreadable_identity_emails_are_504_never_allowed(db, caller, monkeypatch):
    """Fail closed: an identity whose addresses cannot be read is not therefore
    an identity with no locked address."""

    def _down(db_, identity):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(domain_claims, "identity_emails", _down)
    caller("ginny")

    r = client.post("/v1/accounts", json={"name": "x"})
    assert r.status_code == 504
    assert r.json()["detail"]["error"] == "claim_unavailable"
    assert _accounts_in(db) == set()


# ---------------------------------------------------------------------------
# invite_member
# ---------------------------------------------------------------------------


def _invite(identity="ginny", email="ginny@customer.com", account="acct1"):
    return client.post(
        f"/v1/accounts/{account}/members",
        json={"identity": identity, "email": email, "role": "member"},
        headers=AUTH,
    )


def test_inviting_a_locked_address_into_another_account_is_refused(
    db, caller, audits, invite_email
):
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _lock(db)
    caller("alice")

    r = _invite()
    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["error"] == "domain_locked"
    assert detail["message"] == (
        "Accounts for customer.com are managed by another organisation; "
        "its administrators must invite this person."
    )
    assert "holder" not in repr(detail)
    assert "billing_accounts/acct1/members/ginny" not in db._store
    invite_email.assert_not_called()
    [event] = _blocked(audits)
    assert event["actor"] == "alice"
    assert event["account_id"] == "acct1"


def test_an_invitees_recorded_addresses_count_not_just_the_one_typed(db, caller, invite_email):
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _lock(db)
    _person(db, "ginny", "ginny@customer.com")
    caller("alice")

    assert _invite(email="ginny@gmail.com").status_code == 409


def test_the_holding_account_may_invite_its_own_people(db, caller, invite_email):
    _account(db, "holder", "boss")
    _lock(db)
    caller("boss")

    assert _invite(account="holder").status_code == 201
    assert db._store["billing_accounts/holder/members/ginny"]["status"] == "pending"


def test_inviting_an_unlocked_address_is_unchanged(db, caller, invite_email):
    _account(db, "acct1", "alice")
    caller("alice")
    assert _invite(email="ginny@elsewhere.org").status_code == 201


def test_a_guest_listed_address_may_be_invited_elsewhere(db, caller, invite_email):
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _lock(db, guest_allowlist=["ginny@customer.com"])
    caller("alice")
    assert _invite().status_code == 201


# ---------------------------------------------------------------------------
# accept_invite
# ---------------------------------------------------------------------------


def _accept(identity="ginny", account="acct1"):
    return client.post(f"/v1/accounts/{account}/members/{identity}/accept", headers=AUTH)


def test_accepting_after_the_domain_was_verified_is_refused(db, caller, audits):
    """Invited first; the claim was verified inside the 7-day window."""
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("ginny")

    r = _accept()
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "domain_locked"
    assert db._store["billing_accounts/acct1/members/ginny"]["status"] == "pending"
    assert len(_blocked(audits)) == 1


def test_accepting_into_the_holding_account_succeeds(db, caller):
    _account(db, "holder", "boss")
    _member(db, "holder", "ginny", status_="pending")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("ginny")

    assert _accept(account="holder").status_code == 200
    assert db._store["billing_accounts/holder/members/ginny"]["status"] == "active"


def test_accepting_an_unlocked_invite_is_unchanged(db, caller):
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending")
    _person(db, "ginny", "ginny@elsewhere.org")
    caller("ginny")
    assert _accept().status_code == 200


def test_a_grandfathered_pending_row_may_be_accepted(db, caller):
    """`domain_exempt` (§6.3, written by DOM-10) on the row being accepted."""
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending", domain_exempt=True)
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("ginny")
    assert _accept().status_code == 200


# ---------------------------------------------------------------------------
# create_workspace's genesis grants (§1.1(e))
# ---------------------------------------------------------------------------


def _create_workspace(grantees, account="acct1", name="ws1"):
    return client.put(
        f"/v1/workspaces/{name}",
        json={
            "billing_account": account,
            "members": [{"identity": g, "role": "owner"} for g in grantees],
        },
        headers=AUTH,
    )


def test_a_locked_outsider_cannot_be_a_genesis_grantee(db, caller, catalog, audits):
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("alice")

    r = _create_workspace(["alice", "ginny"])
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "domain_locked"
    # Refused before any write: nothing to roll back, and no grants.
    assert catalog["provisioned"] == []
    assert "workspaces/ws1" not in db._store
    catalog["genesis"].assert_not_called()
    assert [e["identity"] for e in _blocked(audits)] == ["ginny"]


def test_a_member_of_the_billing_account_is_not_asked(db, caller, catalog):
    """Already in this organisation: not a new assignment, whatever their domain."""
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("alice")

    assert _create_workspace(["alice", "ginny"]).status_code == 201
    catalog["genesis"].assert_called_once()


def test_a_pending_invitee_is_still_an_outsider(db, caller, catalog):
    """Only an active member is already in the organisation. An invite not yet
    accepted is not an assignment that was checked."""
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("alice")

    assert _create_workspace(["alice", "ginny"]).status_code == 409
    catalog["genesis"].assert_not_called()


def test_an_unlocked_outsider_may_be_a_genesis_grantee(db, caller, catalog):
    _account(db, "acct1", "alice")
    _person(db, "ginny", "ginny@elsewhere.org")
    caller("alice")
    assert _create_workspace(["alice", "ginny"]).status_code == 201


def test_the_holding_accounts_own_workspace_may_grant_its_people(db, caller, catalog):
    _account(db, "holder", "boss")
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("boss")
    assert _create_workspace(["boss", "ginny"], account="holder").status_code == 201


def test_the_wildcard_grantee_is_not_asked(db, caller, catalog):
    _account(db, "acct1", "alice")
    caller("alice")
    assert _create_workspace(["alice", "*"]).status_code == 201


# ---------------------------------------------------------------------------
# Deliberately not enforced
# ---------------------------------------------------------------------------


def test_service_account_creation_is_unaffected(db, caller, audits):
    """A service account has no email and is not a person (§6.5). Asserted so a
    future reader who wonders why it is missing finds the answer here. The
    service account has no recorded email, so were the lock applied it would be
    refused as `email_unusable`."""
    _account(db, "acct1", "alice", plan="payg", payment_method={"brand": "visa", "last4": "4242"})
    _lock(db)
    caller("alice")

    r = client.post("/v1/accounts/acct1/service-accounts", json={"identity": "scanbot"})
    assert r.status_code == 201, r.text
    assert audits == []


# ---------------------------------------------------------------------------
# §11.8: every person-membership write calls the lock
# ---------------------------------------------------------------------------

ROUTES = pathlib.Path(__file__).resolve().parent.parent / "app" / "routes"

# Building one of these, or flipping a row to active, is writing a person's
# membership. A new constructor belongs here the day it is written - DOM-8's
# `new_domain_join_member_doc` included.
PERSON_MEMBER_WRITES = {"new_member_doc", "new_genesis_member_doc", "new_domain_join_member_doc"}
# Granting workspace access to identities at creation (§1.1(e)).
GENESIS_ENTRY = "_bootstrap_genesis_policies"
ENFORCES = {"require_assignment_allowed", "_require_grantees_unlocked"}

EXPECTED_WRITERS = {
    "accounts.py:create_account",
    "domain_join.py:try_domain_join",
    "domain_affected.py:act_on_affected",
    "members.py:invite_member",
    "members.py:accept_invite",
    "workspaces.py:create_workspace",
}


def _names(fn):
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)
    }


def _activates(fn):
    """A dict literal setting `status` to "active" - accept_invite's shape."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if (
                    isinstance(k, ast.Constant)
                    and k.value == "status"
                    and isinstance(v, ast.Constant)
                    and v.value == "active"
                ):
                    return True
    return False


def _writers():
    found = {}
    for path in sorted(ROUTES.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef):
                continue
            names = _names(fn)
            calls_genesis = any(
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == GENESIS_ENTRY
                for n in ast.walk(fn)
            )
            if names & PERSON_MEMBER_WRITES or _activates(fn) or calls_genesis:
                found[f"{path.name}:{fn.name}"] = bool(names & ENFORCES)
    return found


def test_every_person_membership_write_calls_the_lock():
    writers = _writers()
    assert set(writers) == EXPECTED_WRITERS, (
        "the set of routes writing a person's membership changed - a new one "
        "must call require_assignment_allowed and be added to EXPECTED_WRITERS"
    )
    assert all(writers.values()), {k for k, v in writers.items() if not v}


def test_genesis_is_reached_only_through_create_workspace():
    """The lock for genesis grantees lives in create_workspace, not in
    create_genesis_policies (see the comment there). That is only sound while
    nothing else can reach create_genesis_policies."""
    callers = set()
    for path in sorted(ROUTES.rglob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text())):
            if isinstance(fn, ast.FunctionDef):
                for n in ast.walk(fn):
                    if (
                        isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Name)
                        and n.func.id in ("create_genesis_policies", GENESIS_ENTRY)
                    ):
                        callers.add(f"{fn.name}->{n.func.id}")
    assert callers == {
        "_bootstrap_genesis_policies->create_genesis_policies",
        "create_workspace->_bootstrap_genesis_policies",
    }


# ---------------------------------------------------------------------------
# GET /v1/invitations/me - the pending invite, and whether the lock allows it
# ---------------------------------------------------------------------------


def _my_invitation():
    r = client.get("/v1/invitations/me", headers=AUTH)
    assert r.status_code == 200
    return r.json()["invitation"]


def test_no_invite_is_null(db, caller):
    _account(db, "acct1", "alice")
    caller("ginny")
    assert _my_invitation() is None


def test_an_active_membership_is_not_an_invite(db, caller):
    _account(db, "acct1", "alice")
    caller("alice")
    assert _my_invitation() is None


def test_a_pending_invite_is_returned_unblocked(db, caller, audits):
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending", invited_by="alice",
            invite_expires_at=9_999_999_999_999)
    _person(db, "ginny", "ginny@example.org")
    caller("ginny")

    invite = _my_invitation()
    assert invite["account_id"] == "acct1"
    assert invite["account_name"] == "acct1"
    assert invite["role"] == "member"
    assert invite["invited_by"] == "alice"
    assert invite["expired"] is False
    assert invite["blocked"] is None
    assert audits == []  # a read: nothing audited


def test_an_invite_the_lock_refuses_says_so_without_auditing(db, caller, audits):
    """Invited elsewhere, but the domain is held: accept would be 409, so the
    page offers Decline instead. Reading that is not an attempt - no audit."""
    _account(db, "holder", "boss")
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending", invite_expires_at=9_999_999_999_999)
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("ginny")

    invite = _my_invitation()
    assert invite["blocked"]["error"] == "domain_locked"
    assert "customer.com" in invite["blocked"]["message"]
    assert "holder" not in str(invite["blocked"])  # never names the holder
    assert _blocked(audits) == []


def test_an_invite_from_the_holding_account_is_not_blocked(db, caller):
    _account(db, "holder", "boss")
    _member(db, "holder", "ginny", status_="pending", invite_expires_at=9_999_999_999_999)
    _person(db, "ginny", "ginny@customer.com")
    _lock(db)
    caller("ginny")

    assert _my_invitation()["blocked"] is None


def test_an_expired_invite_is_still_returned(db, caller):
    """It still occupies the one membership slot, so it has to be visible to
    be declined."""
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending", invite_expires_at=2)
    _person(db, "ginny", "ginny@example.org")
    caller("ginny")

    assert _my_invitation()["expired"] is True


def test_declining_your_own_invite_frees_the_slot(db, caller):
    """Decline is DELETE as yourself - no admin needed - and afterwards there
    is no invite."""
    _account(db, "acct1", "alice")
    _member(db, "acct1", "ginny", status_="pending", invite_expires_at=9_999_999_999_999)
    _person(db, "ginny", "ginny@example.org")
    caller("ginny")

    assert client.delete("/v1/accounts/acct1/members/ginny", headers=AUTH).status_code == 200
    assert _my_invitation() is None

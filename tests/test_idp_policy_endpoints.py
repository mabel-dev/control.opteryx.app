"""Tests for `/v1/accounts/{id}/idp-policy`.

The domain claims that back it are tested in `test_domains_endpoints.py`.

Same pattern as `test_members_endpoints.py`: mount the routers on a small
self-contained app and fake out Firestore with `tests/fakes.py`.

The guards on the write path get the most attention here, because they are
what stands between this feature and a customer locking their own organisation
out of the product. A policy that refuses sign-ins is only safe to edit if
editing it is hard to get catastrophically wrong.
"""

import time
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.routes.v1.idp_policy as idp_routes
from app.auth.deps import require_bearer_token
from app.idp_policy import DenialReason

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(idp_routes.router)

client = TestClient(app)

TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
OTHER_TENANT = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(idp_routes, "_get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture
def as_caller():
    """Sign in as an identity with a given auth context.

    Defaults to a fresh Microsoft sign-in from the allowed tenant, because
    that is the state a billing_admin is actually in when they open the
    settings page - the guards that matter are the ones that fire when this
    deviates.
    """

    def _set(identity, **claims):
        payload = {
            "sub": identity,
            "auth_method": "oauth",
            "idp": "microsoft",
            "idp_tenant": TENANT,
            "email": f"{identity}@customer.com",
            "amr": ["pwd", "mfa"],
            "auth_time": int(time.time()),
        }
        payload.update(claims)
        app.dependency_overrides[require_bearer_token] = lambda: payload

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_account(db, account_id="acct1", policy=None):
    doc = {"name": "Acme Corp", "status": "active", "plan": "free"}
    if policy is not None:
        doc["idp_policy"] = policy
    db.seed(f"billing_accounts/{account_id}", doc)


def _seed_member(db, account_id, identity, role="billing_admin", status_="active", last_auth=None):
    doc = {"identity": identity, "role": role, "status": status_}
    db.seed(f"billing_accounts/{account_id}/members/{identity}", doc)
    if last_auth is not None:
        db.seed(f"clients/{identity}", {"status": "active", "last_auth": last_auth})


def _policy_body(**overrides):
    body = {
        "enforced": True,
        "providers": ["microsoft"],
        "microsoft": {"tenants": [TENANT], "allow_personal_accounts": False},
    }
    body.update(overrides)
    return body


def _ms_auth(tenant=TENANT):
    return {"provider": "microsoft", "tenant": tenant, "method": "oauth"}


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


def test_get_returns_unconfigured_for_account_without_policy(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.get("/v1/accounts/acct1/idp-policy")
    assert r.status_code == 200
    assert r.json() == {"idp_policy": None, "configured": False}


def test_any_active_member_may_read(db, as_caller):
    """Knowing the rules you must satisfy to sign in is not privileged, and
    hiding them from members only produces support tickets."""
    _seed_account(db, policy={"version": 1, "enforced": True, "providers": ["microsoft"]})
    _seed_member(db, "acct1", "bob", role="member")
    as_caller("bob")

    r = client.get("/v1/accounts/acct1/idp-policy")
    assert r.status_code == 200
    assert r.json()["configured"] is True


def test_non_member_gets_404_not_403(db, as_caller):
    """An account someone else belongs to must not be distinguishable from one
    that does not exist."""
    _seed_account(db)
    as_caller("stranger")
    assert client.get("/v1/accounts/acct1/idp-policy").status_code == 404


# ---------------------------------------------------------------------------
# Write: authorization
# ---------------------------------------------------------------------------


def test_plain_member_cannot_write(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "bob", role="member", last_auth=_ms_auth())
    as_caller("bob")

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.status_code == 403


def test_machine_credential_cannot_write(db, as_caller):
    """A PAT must not be able to enable or disable a tenant lock - that
    inverts the control, since constraining machine credentials is part of
    what the policy is for."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice", auth_method="machine", idp=None, idp_tenant=None)

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.status_code == 403
    assert "machine credentials" in r.json()["detail"]


def test_stale_session_cannot_write(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice", auth_time=int(time.time()) - 7200)

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.status_code == 403
    assert "sign in again" in r.json()["detail"]


def test_token_without_auth_context_cannot_write(db, as_caller):
    """A token minted before authenticate.opteryx stamped these claims is
    unattributable. Refusing is the safe direction - the alternative is
    letting an unattributable session rewrite the sign-in rules."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice", auth_method=None)

    assert client.put("/v1/accounts/acct1/idp-policy", json=_policy_body()).status_code == 403


# ---------------------------------------------------------------------------
# Write: the guards
# ---------------------------------------------------------------------------


def test_write_succeeds_and_bumps_version(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.status_code == 200
    assert r.json()["idp_policy"]["version"] == 1
    assert db._store["billing_accounts/acct1"]["idp_policy"]["version"] == 1

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.json()["idp_policy"]["version"] == 2


def test_version_bump_is_what_invalidates_old_sessions(db, as_caller):
    """The bump is not cosmetic: a refresh session recording a lower version is
    refused at mint, so tightening a policy cannot be outlived by sessions
    issued before it."""
    _seed_account(db, policy={"version": 7, "enforced": True})
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())
    assert r.json()["idp_policy"]["version"] == 8


def test_self_lockout_is_refused_by_default(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    _seed_member(db, "acct1", "backup", last_auth=_ms_auth(OTHER_TENANT))
    as_caller("alice")

    # A policy naming only the *other* tenant denies alice's own session.
    body = _policy_body(microsoft={"tenants": [OTHER_TENANT], "allow_personal_accounts": False})
    r = client.put("/v1/accounts/acct1/idp-policy", json=body)

    assert r.status_code == 409
    detail = r.json()["detail"]
    assert detail["error"] == "would_lock_out_caller"
    assert detail["reason"] == DenialReason.TENANT_NOT_ALLOWED
    assert "preview" in detail
    # and nothing was written
    assert "idp_policy" not in db._store["billing_accounts/acct1"]


def test_self_lockout_can_be_forced(db, as_caller):
    """An admin migrating to a new tenant may legitimately need to lock
    themselves out - but never silently."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    _seed_member(db, "acct1", "backup", last_auth=_ms_auth(OTHER_TENANT))
    as_caller("alice")

    body = _policy_body(microsoft={"tenants": [OTHER_TENANT], "allow_personal_accounts": False})
    r = client.put("/v1/accounts/acct1/idp-policy?force=true", json=body)

    assert r.status_code == 200
    assert r.json()["preview"]["would_lock_out_caller"] is True


def test_zero_surviving_admins_is_refused_even_with_force(db, as_caller):
    """`force` does not apply here: this is the state from which nobody can
    undo the mistake."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    body = _policy_body(microsoft={"tenants": [OTHER_TENANT], "allow_personal_accounts": False})
    r = client.put("/v1/accounts/acct1/idp-policy?force=true", json=body)

    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "no_surviving_billing_admin"
    assert "idp_policy" not in db._store["billing_accounts/acct1"]


def test_invalid_policy_is_rejected_with_detail(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    body = _policy_body(microsoft={"tenants": [], "allow_personal_accounts": False})
    r = client.put("/v1/accounts/acct1/idp-policy", json=body)

    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "invalid_policy"
    assert any("at least one tenant" in p for p in r.json()["detail"]["problems"])


# ---------------------------------------------------------------------------
# idp_bound propagation
# ---------------------------------------------------------------------------


def test_write_stamps_idp_bound_on_active_members(db, as_caller):
    """The flag is what lets enforcement fail closed for opted-in accounts
    without a Firestore blip taking authentication down for everyone else."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    _seed_member(db, "acct1", "bob", role="member", last_auth=_ms_auth())
    _seed_member(db, "acct1", "pending", role="member", status_="pending")
    db.seed("clients/pending", {"status": "active"})
    as_caller("alice")

    client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())

    assert db._store["clients/alice"]["idp_bound"] is True
    assert db._store["clients/alice"]["idp_bound_account"] == "acct1"
    assert db._store["clients/bob"]["idp_bound"] is True
    # A pending invite is not a member yet.
    assert "idp_bound" not in db._store["clients/pending"]


def test_delete_clears_idp_bound(db, as_caller):
    _seed_account(db, policy={"version": 1, "enforced": True})
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    db.seed("clients/alice", {"status": "active", "idp_bound": True})
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/idp-policy")
    assert r.status_code == 200
    assert r.json()["configured"] is False
    assert db._store["clients/alice"]["idp_bound"] is False
    assert db._store["clients/alice"]["idp_bound_account"] is None


def test_propagation_failure_does_not_fail_the_policy_write(db, as_caller, monkeypatch):
    """A failed flag write must not fail the policy write.

    Stamping `idp_bound` with no policy behind it denies every sign-in for
    that identity, which is far worse than a missed write that the next
    membership or policy change re-derives.

    The failure is injected at the Firestore call rather than by patching
    `set_idp_bound` itself: patching the helper would test the mock's
    behaviour, not the `try/except` inside the helper that is the thing
    actually keeping the request alive.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    real_collection = db.collection

    def _failing_collection(name):
        ref = real_collection(name)
        if name == "clients":
            real_document = ref.document

            def _failing_document(doc_id=None):
                doc_ref = real_document(doc_id)
                monkeypatch.setattr(
                    doc_ref,
                    "update",
                    lambda *a, **k: (_ for _ in ()).throw(RuntimeError("firestore down")),
                    raising=False,
                )
                return doc_ref

            monkeypatch.setattr(ref, "document", _failing_document, raising=False)
        return ref

    monkeypatch.setattr(db, "collection", _failing_collection, raising=False)

    r = client.put("/v1/accounts/acct1/idp-policy", json=_policy_body())

    assert r.status_code == 200
    assert db._store["billing_accounts/acct1"]["idp_policy"]["version"] == 1
    # The flag genuinely did not land - that is the trade being asserted.
    assert "idp_bound" not in db._store["clients/alice"]


def test_delete_is_idempotent(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/idp-policy")
    assert r.status_code == 200
    assert r.json() == {"idp_policy": None, "configured": False}


# ---------------------------------------------------------------------------
# Preview
# ---------------------------------------------------------------------------


def test_preview_writes_nothing(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    _seed_member(db, "acct1", "bob", role="member", last_auth={"provider": "google"})
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/idp-policy/preview", json=_policy_body())

    assert r.status_code == 200
    body = r.json()
    assert body["summary"] == {"allowed": 1, "denied": 1, "unknown": 0, "total": 2}
    assert body["would_lock_out_caller"] is False
    assert "idp_policy" not in db._store["billing_accounts/acct1"]


def test_preview_reports_problems_without_rejecting(db, as_caller):
    """Preview is for exploring a candidate; it should describe what is wrong
    rather than refuse to answer."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    body = _policy_body(microsoft={"tenants": [], "allow_personal_accounts": False})
    r = client.post("/v1/accounts/acct1/idp-policy/preview", json=body)

    assert r.status_code == 200
    assert r.json()["problems"]


# ---------------------------------------------------------------------------
# Denials feed
# ---------------------------------------------------------------------------


def test_denials_empty_is_not_an_error(db, as_caller):
    """"No denials" is the normal, healthy state and must not read as a
    failure."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")

    r = client.get("/v1/accounts/acct1/idp-policy/denials")
    assert r.status_code == 200
    assert r.json() == {"denials": [], "count": 0}


def test_denials_are_newest_first(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    for n, ts in enumerate([100, 300, 200]):
        db.seed(
            f"billing_accounts/acct1/idp_denials/d{n}",
            {
                "timestamp": ts,
                "identity": f"user{n}",
                "reason": DenialReason.TENANT_NOT_ALLOWED,
                "event": "idp_policy.denied",
            },
        )
    as_caller("alice")

    r = client.get("/v1/accounts/acct1/idp-policy/denials")
    assert [d["timestamp"] for d in r.json()["denials"]] == [300, 200, 100]


def test_denials_distinguish_audit_only_from_enforced(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    db.seed(
        "billing_accounts/acct1/idp_denials/d1",
        {"timestamp": 1, "identity": "bob", "event": "idp_policy.would_deny"},
    )
    as_caller("alice")

    assert client.get("/v1/accounts/acct1/idp-policy/denials").json()["denials"][0][
        "enforced"
    ] is False


def test_denials_require_billing_admin(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "bob", role="member")
    as_caller("bob")
    assert client.get("/v1/accounts/acct1/idp-policy/denials").status_code == 403


# ---------------------------------------------------------------------------
# Agreement with authenticate.opteryx
# ---------------------------------------------------------------------------


def test_a_connected_app_cannot_change_the_policy(db, as_caller):
    """authenticate.opteryx marks a token a connected app holds `oauth_app`."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice", auth_method="oauth_app")
    assert client.put("/v1/accounts/acct1/idp-policy", json=_policy_body()).status_code == 403
    assert client.delete("/v1/accounts/acct1/idp-policy").status_code == 403


def test_a_pending_admin_is_not_a_surviving_admin(db, as_caller):
    """Someone who has not accepted their invite cannot undo a lockout."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth(OTHER_TENANT))
    _seed_member(db, "acct1", "invited", status_="pending", last_auth=_ms_auth())
    as_caller("alice")
    r = client.put("/v1/accounts/acct1/idp-policy?force=true", json=_policy_body())
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "no_surviving_billing_admin"


def test_email_domains_use_the_address_last_signed_in_with(db, as_caller):
    """Tokens carry no email, so the caller's comes from their own record."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth={**_ms_auth(), "email": "alice@customer.com"})
    as_caller("alice", email=None)
    url = "/v1/accounts/acct1/idp-policy"
    assert client.put(url, json=_policy_body(email_domains=["customer.com"])).status_code == 200
    assert client.put(url, json=_policy_body(email_domains=["other.com"])).status_code == 409


def test_versions_are_not_reused_after_a_delete(db, as_caller):
    """Or a session begun under the old version 1 would pass for the new one."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")
    url = "/v1/accounts/acct1/idp-policy"
    assert client.put(url, json=_policy_body()).json()["idp_policy"]["version"] == 1
    assert client.delete(url).status_code == 200
    assert client.put(url, json=_policy_body()).json()["idp_policy"]["version"] == 2


def test_warns_that_machine_credentials_are_a_separate_switch(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice", last_auth=_ms_auth())
    as_caller("alice")
    url = "/v1/accounts/acct1/idp-policy"
    warnings = client.put(url, json=_policy_body()).json()["preview"]["warnings"]
    assert any("machine_credentials" in w for w in warnings)
    closed = _policy_body(machine_credentials={"allowed": False})
    assert not any(
        "machine_credentials" in w
        for w in client.put(url, json=closed).json()["preview"]["warnings"]
    )

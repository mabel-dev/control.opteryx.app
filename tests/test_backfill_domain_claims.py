"""scripts/backfill_domain_claims.py - migration M1 of domain-locking.md §7.

What these pin: a dry run writes nothing; --apply adds every missing field
and changes none that is present; `status` comes from `verified`; nothing
starts auto-joining; a second run is a no-op; disagreements are reported, not
fixed, and make the run exit non-zero; and the database defaults to `clients`,
never to the stale `(default)` copy.
"""

import copy
import importlib.util
import os

import pytest

import app.routes.v1.domains as domains_routes

from tests.fakes import FakeFirestore

_SPEC = importlib.util.spec_from_file_location(
    "backfill_domain_claims",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "backfill_domain_claims.py"),
)
script = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(script)


def _legacy(domain, verified):
    """A claim exactly as the routes wrote it before DOM-3."""
    return {
        "domain": domain,
        "verified": verified,
        "verified_at": 1_700_000_000 if verified else None,
        "claimed_at": 1_699_000_000,
        "claimed_by": "someone",
    }


def _path(account, domain):
    return f"billing_accounts/{account}/domains/{domain}"


def _seeded(*claims):
    db = FakeFirestore()
    for account, domain, doc in claims:
        db.seed(_path(account, domain), doc)
    return db


def test_a_dry_run_writes_nothing(capsys):
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    before = copy.deepcopy(db._store)

    assert script.backfill(db, apply=False) == 0
    assert db._store == before
    assert "WOULD UPDATE acct1/customer.com" in capsys.readouterr().out


@pytest.mark.parametrize("verified,expected", [(True, "verified"), (False, "pending")])
def test_apply_brings_a_legacy_claim_to_the_dom3_shape(verified, expected):
    legacy = _legacy("customer.com", verified)
    db = _seeded(("acct1", "customer.com", legacy))

    assert script.backfill(db, apply=True) == 0
    stored = db._store[_path("acct1", "customer.com")]
    assert stored == {**legacy, "status": expected, **domains_routes.claim_defaults()}
    assert stored["auto_join"] is False


def test_fields_already_present_are_left_alone():
    """A claim half-way there - an admin already set a policy, or the script was
    interrupted - keeps every value it has."""
    doc = {
        **_legacy("customer.com", True),
        "status": "at_risk",
        "auto_join": True,
        "default_workspaces": ["analytics"],
    }
    db = _seeded(("acct1", "customer.com", doc))

    script.backfill(db, apply=True)
    stored = db._store[_path("acct1", "customer.com")]
    assert stored["status"] == "at_risk"
    assert stored["auto_join"] is True
    assert stored["default_workspaces"] == ["analytics"]
    assert stored["guest_allowlist"] == []


def test_a_second_run_writes_nothing():
    db = _seeded(
        ("acct1", "customer.com", _legacy("customer.com", True)),
        ("acct2", "example.org", _legacy("example.org", False)),
    )
    script.backfill(db, apply=True)
    versions = {p: db._store.version(p) for p in db._store}

    assert script.backfill(db, apply=True) == 0
    assert {p: db._store.version(p) for p in db._store} == versions


def test_a_claim_made_since_dom3_is_already_current(capsys):
    doc = {**_legacy("customer.com", False), "status": "pending", **domains_routes.claim_defaults()}
    db = _seeded(("acct1", "customer.com", doc))
    version = db._store.version(_path("acct1", "customer.com"))

    assert script.backfill(db, apply=True) == 0
    assert db._store.version(_path("acct1", "customer.com")) == version
    assert "1 already current" in capsys.readouterr().out


def test_an_unrecognised_status_is_replaced_from_the_boolean():
    """`claim_status` already reads an unknown status as derived from `verified`,
    so writing that down changes no answer anyone gets."""
    db = _seeded(("acct1", "customer.com", {**_legacy("customer.com", True), "status": "Verified"}))
    script.backfill(db, apply=True)
    assert db._store[_path("acct1", "customer.com")]["status"] == "verified"


@pytest.mark.parametrize(
    "status_,verified",
    [("pending", True), ("verified", False), ("at_risk", False)],
)
def test_a_status_contradicting_the_boolean_is_reported_not_fixed(capsys, status_, verified):
    doc = {**_legacy("customer.com", verified), "status": status_}
    db = _seeded(("acct1", "customer.com", doc))

    assert script.backfill(db, apply=True) == 1
    assert db._store[_path("acct1", "customer.com")]["status"] == status_
    assert "STATUS DISAGREES" in capsys.readouterr().out


@pytest.mark.parametrize("verified", [True, False])
def test_a_revoked_claim_agrees_with_either_boolean(verified):
    doc = {**_legacy("customer.com", verified), "status": "revoked"}
    db = _seeded(("acct1", "customer.com", doc))
    assert script.backfill(db, apply=True) == 0


def test_a_domain_field_that_is_not_the_id_is_reported(capsys):
    db = _seeded(("acct1", "customer.com", _legacy("Customer.com", False)))
    assert script.backfill(db, apply=True) == 1
    assert "ID MISMATCH" in capsys.readouterr().out


def test_a_domain_verified_by_two_accounts_is_reported(capsys):
    """Possible under §4's race. Neither is touched beyond the backfill; M2
    refuses to go further until a human picks."""
    db = _seeded(
        ("acct1", "customer.com", _legacy("customer.com", True)),
        ("acct2", "customer.com", _legacy("customer.com", True)),
        ("acct3", "customer.com", _legacy("customer.com", False)),
    )
    assert script.backfill(db, apply=True) == 1
    out = capsys.readouterr().out
    assert "SEVERAL VERIFIED" in out
    assert "customer.com: acct1, acct2" in out


def test_other_subcollections_are_not_touched():
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    db.seed("billing_accounts/acct1/members/alice", {"role": "billing_admin"})
    member = copy.deepcopy(db._store["billing_accounts/acct1/members/alice"])

    script.backfill(db, apply=True)
    assert db._store["billing_accounts/acct1/members/alice"] == member


def test_the_database_defaults_to_clients(monkeypatch):
    """Not `(default)`: a local run would otherwise backfill the stale copy and
    report success while the live claims stayed as they were."""
    opened = []
    monkeypatch.setattr(
        script, "_get_firestore_client", lambda db=None: opened.append(db) or FakeFirestore()
    )
    monkeypatch.setattr("sys.argv", ["backfill_domain_claims.py"])

    assert script.main() == 0
    assert opened == ["clients"]


# ---------------------------------------------------------------------------
# M2: the registry (DOM-4)
# ---------------------------------------------------------------------------

REGISTRY = "verified_domains/customer.com"


def _registered(db):
    return {p: d for p, d in db._store.items() if p.startswith("verified_domains/")}


@pytest.mark.parametrize(
    "doc",
    [
        pytest.param(_legacy("customer.com", True), id="legacy-verified"),
        pytest.param({**_legacy("customer.com", True), "status": "at_risk"}, id="at_risk"),
    ],
)
def test_a_domain_one_account_holds_is_registered(doc):
    db = _seeded(("acct1", "customer.com", doc))

    assert script.backfill(db, apply=True) == 0
    assert db._store[REGISTRY] == {
        "account_id": "acct1",
        "domain": "customer.com",
        "verified_at": 1_700_000_000,
    }


@pytest.mark.parametrize(
    "doc",
    [
        pytest.param(_legacy("customer.com", False), id="legacy-pending"),
        pytest.param({**_legacy("customer.com", True), "status": "revoked"}, id="revoked"),
    ],
)
def test_a_claim_that_does_not_enforce_is_not_registered(doc):
    db = _seeded(("acct1", "customer.com", doc))
    assert script.backfill(db, apply=True) == 0
    assert _registered(db) == {}


def test_a_dry_run_registers_nothing(capsys):
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    script.backfill(db, apply=False)
    assert _registered(db) == {}
    assert "WOULD REGISTER customer.com -> acct1" in capsys.readouterr().out


def test_a_domain_verified_twice_is_not_registered_for_either():
    """§7 M2: the script must not pick a winner."""
    db = _seeded(
        ("acct1", "customer.com", _legacy("customer.com", True)),
        ("acct2", "customer.com", {**_legacy("customer.com", True), "status": "at_risk"}),
        ("acct3", "example.org", _legacy("example.org", True)),
    )
    assert script.backfill(db, apply=True) == 1
    assert REGISTRY not in db._store
    assert db._store["verified_domains/example.org"]["account_id"] == "acct3"


@pytest.mark.parametrize(
    "doc",
    [
        pytest.param(
            {**_legacy("customer.com", False), "status": "verified"}, id="status-disagrees"
        ),
        pytest.param(_legacy("Customer.com", True), id="id-mismatch"),
    ],
)
def test_a_claim_awaiting_a_decision_is_not_registered(doc):
    db = _seeded(("acct1", "customer.com", doc))
    assert script.backfill(db, apply=True) == 1
    assert _registered(db) == {}


def test_a_registry_document_that_agrees_is_left_alone():
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 5})
    version = db._store.version(REGISTRY)

    assert script.backfill(db, apply=True) == 0
    assert db._store.version(REGISTRY) == version


def test_a_registry_document_naming_someone_else_is_reported_not_changed(capsys):
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    db.seed(REGISTRY, {"account_id": "acct9", "domain": "customer.com", "verified_at": 5})

    assert script.backfill(db, apply=True) == 1
    assert db._store[REGISTRY]["account_id"] == "acct9"
    assert "REGISTRY DISAGREES" in capsys.readouterr().out


def test_a_registry_document_with_no_enforcing_claim_is_reported(capsys):
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", False)))
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 5})

    assert script.backfill(db, apply=True) == 1
    assert REGISTRY in db._store
    assert "REGISTRY ORPHANED" in capsys.readouterr().out


def test_registering_is_idempotent():
    db = _seeded(("acct1", "customer.com", _legacy("customer.com", True)))
    assert script.backfill(db, apply=True) == 0
    version = db._store.version(REGISTRY)
    assert script.backfill(db, apply=True) == 0
    assert db._store.version(REGISTRY) == version

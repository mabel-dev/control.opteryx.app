"""Unit tests for the genesis validation helpers in app/routes/v1/access.py and
app/models/policy.py, using an in-memory Firestore double (see tests/fakes.py)
instead of a live database.

The pattern/authority/deconfliction helpers these tests also used to cover went
with the policy CRUD endpoints -- that surface is SQL now (`GRANT`/`REVOKE`/
`SHOW GRANTS ON`), and `opteryx_access` owns those rules for both.
"""

import pytest
from opteryx_access import RESERVED_WORKSPACES
from opteryx_access import InvalidPatternError

from app.models.policy import validate_wildcard_rule
from app.models.policy import workspace_policy_pattern
from app.routes.v1.access import WILDCARD_PRINCIPAL
from app.routes.v1.access import _lookup_user_record
from tests.fakes_access import FakeFirestore


# --- validate_wildcard_rule (pre-existing, exercised for context) ------------


def test_wildcard_principal_requires_exact_pattern():
    with pytest.raises(ValueError):
        validate_wildcard_rule(WILDCARD_PRINCIPAL, "")
    with pytest.raises(ValueError):
        validate_wildcard_rule(WILDCARD_PRINCIPAL, "analytics.*")
    validate_wildcard_rule(WILDCARD_PRINCIPAL, "analytics.sales.revenue")  # no raise


def test_named_principal_may_use_a_wildcard_pattern():
    validate_wildcard_rule("alice", "analytics.*")  # no raise


# --- workspace_policy_pattern ------------------------------------------------
#
# A thin adapter over `opteryx_access.validate_workspace_pattern`: the rules
# are the library's, and what this service owns is only that a refusal
# surfaces as the `ValueError` its routes turn into a 400.

# Each would be filed under a Firestore key of its own while its pattern
# covers another workspace's resources (SEC-06 / OPTERYX-ACCESS-1), or would
# route around a reservation.
REFUSED_WORKSPACES = [
    "victim.*",
    "victim.sales",
    "*",
    "a.b",
    "pub*",
    "d?mo",
    "vict[i]m",
    "Victim",
    "\u212aevin",  # KELVIN SIGN, lowercases to ASCII "k"
    "\uff56ictim",  # FULLWIDTH v
    "vict\u0456m",  # CYRILLIC i
    "victim ",
    "victim\n",
    "victim/x",
    "",
    "$victim",
    "analytics.information_schema",
]


@pytest.mark.parametrize("workspace", REFUSED_WORKSPACES)
def test_escaping_workspace_names_are_rejected(workspace):
    with pytest.raises(ValueError):
        workspace_policy_pattern(workspace)


@pytest.mark.parametrize("workspace", RESERVED_WORKSPACES)
def test_every_library_reserved_workspace_is_rejected(workspace):
    # Pinned to the library's tuple rather than a transcription, so a
    # workspace the library reserves later is refused here without an edit.
    with pytest.raises(ValueError):
        workspace_policy_pattern(workspace)


def test_refusal_is_the_librarys_and_keeps_its_message():
    with pytest.raises(ValueError) as caught:
        workspace_policy_pattern("demo")
    assert isinstance(caught.value.__cause__, InvalidPatternError)
    assert "'demo'" in str(caught.value)


@pytest.mark.parametrize("workspace", ["analytics", "opteryx", "acme_2026"])
def test_ordinary_workspaces_get_their_whole_workspace_pattern(workspace):
    assert workspace_policy_pattern(workspace) == f"{workspace}.*"


def test_non_grantable_reservations_match_the_library():
    # scripts/reserve_workspace_names.py holds every name a customer must never
    # own because no grant on it can be written. That is exactly the library's
    # reserved set; the script's copy is spelled out for readability, and this
    # is what stops it drifting the way the old `_RESERVED_WORKSPACES` did.
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "reserve_workspace_names.py"
    spec = importlib.util.spec_from_file_location("reserve_workspace_names", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert set(module.RESERVATIONS["non_grantable"]["names"]) == set(RESERVED_WORKSPACES)
    statuses = module._resolved()  # also rejects a name listed in two groups
    for workspace in RESERVED_WORKSPACES:
        assert workspace in module.REASONS, workspace
    # `public` is an ordinary workspace now: still unclaimable, but held as a
    # system-owned name whose access is ordinary policies, not a reserved one.
    assert "public" in module.RESERVATIONS["system_owned"]["names"]
    assert "public" not in RESERVED_WORKSPACES
    assert "without signing in" in statuses["demo"]


# --- _lookup_user_record ------------------------------------------------------


def test_lookup_user_record_finds_current_client(monkeypatch):
    db = FakeFirestore()
    db.seed("clients/xb500", {"status": "active"})
    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: db)

    record = _lookup_user_record("xb500")
    assert record == {"status": "active"}


def test_lookup_user_record_falls_back_to_legacy_auth_client(monkeypatch):
    # Pre-migration accounts that haven't been touched since authenticate.opteryx's
    # 2026-08 `clients` consolidation may only exist under the legacy collection.
    db = FakeFirestore()
    db.seed("auth_clients/bastian", {"status": "active"})
    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: db)

    record = _lookup_user_record("bastian")
    assert record == {"status": "active"}


def test_lookup_user_record_prefers_current_client_over_legacy(monkeypatch):
    db = FakeFirestore()
    db.seed("clients/xb500", {"status": "active"})
    db.seed("auth_clients/xb500", {"status": "stale"})
    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: db)

    record = _lookup_user_record("xb500")
    assert record == {"status": "active"}


def test_lookup_user_record_finds_client_by_linked_identity_email(monkeypatch):
    db = FakeFirestore()
    db.seed("clients/xb500", {"status": "active"})
    db.seed(
        "clients/xb500/identities/idp-1",
        {"email": "alice@example.com", "provider": "google"},
    )
    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: db)

    record = _lookup_user_record("alice@example.com")
    assert record == {"status": "active"}

    # lookup is case-insensitive against the stored (lowercased) email
    record = _lookup_user_record("ALICE@EXAMPLE.COM")
    assert record == {"status": "active"}


def test_lookup_user_record_returns_none_when_not_found(monkeypatch):
    db = FakeFirestore()
    monkeypatch.setattr("app.routes.v1.access._get_firestore_client", lambda database=None: db)

    assert _lookup_user_record("nobody") is None


def test_reservation_marks_only_an_unowned_existing_namespace(monkeypatch):
    # SEC-06 CTRL-2: `system` etc. had a `$properties` but no `reserved`, so the
    # script skipped them and any billing admin could claim them. An existing
    # doc is marked only when nobody pays for it and nobody holds a policy on it.
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "reserve_workspace_names.py"
    spec = importlib.util.spec_from_file_location("reserve_workspace_names", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    db = FakeFirestore()
    db.seed("unowned/$properties", {"note": "kept", "status": "old prose"})
    db.seed("paid/$properties", {"billing-account-id": "acct1"})
    db.seed("granted/$properties", {})
    db.seed("granted/$policies/access/p1", {"principal": "alice", "role": "owner", "pattern": "granted.*"})
    monkeypatch.setattr(module, "_catalog_database", lambda: "catalogs")
    monkeypatch.setattr(module, "_get_firestore_client", lambda database: db)

    in_use = module.reserve({"unowned": "s", "paid": "s", "granted": "s"}, dry_run=False)

    assert in_use == 2
    assert db._store["unowned/$properties"]["reserved"] is True
    assert db._store["unowned/$properties"]["note"] == "kept"
    assert db._store["unowned/$properties"]["previous-status"] == "old prose"
    assert "reserved" not in db._store["paid/$properties"]
    assert "reserved" not in db._store["granted/$properties"]

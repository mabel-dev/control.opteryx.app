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

from app.models.policy import validate_pattern_does_not_target_reserved_resource
from app.models.policy import validate_wildcard_rule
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


# --- validate_pattern_does_not_target_reserved_resource ----------------------
#
# A thin adapter over `opteryx_access.validate_pattern`: the rules are the
# library's, and what this service owns is only that a refusal surfaces as the
# `ValueError` its routes turn into a 400.


@pytest.mark.parametrize(
    "pattern",
    [
        "public.*",
        "public.security",
        "personal.*",
        "personal.alice.dataset",
        # Reserved by the library but never by this service's old local copy,
        # which had drifted to ("public", "personal").
        "samples.*",
        "samples.tpch_sf1.lineitem",
        "demo.*",
        "demo.planets",
        # A non-literal workspace segment could route around the reservation.
        "*.*",
        "pub*.*",
        "d?mo.*",
        "*.information_schema.*",
        "analytics.information_schema.tables",
    ],
)
def test_reserved_patterns_are_rejected(pattern):
    with pytest.raises(ValueError):
        validate_pattern_does_not_target_reserved_resource(pattern)


@pytest.mark.parametrize("workspace", RESERVED_WORKSPACES)
def test_every_library_reserved_workspace_is_rejected(workspace):
    # Pinned to the library's tuple rather than a transcription, so a
    # workspace the library reserves later is refused here without an edit.
    with pytest.raises(ValueError):
        validate_pattern_does_not_target_reserved_resource(f"{workspace}.*")


def test_refusal_is_the_librarys_and_keeps_its_message():
    with pytest.raises(ValueError) as caught:
        validate_pattern_does_not_target_reserved_resource("demo.*")
    assert isinstance(caught.value.__cause__, InvalidPatternError)
    assert "'demo'" in str(caught.value)


@pytest.mark.parametrize("pattern", ["analytics.*", "analytics.sales.revenue", "opteryx.ops.billing"])
def test_ordinary_patterns_are_allowed(pattern):
    validate_pattern_does_not_target_reserved_resource(pattern)  # no raise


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
    assert "anonymous" not in module.REASONS["public"]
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

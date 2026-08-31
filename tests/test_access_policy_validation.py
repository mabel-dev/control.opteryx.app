"""Unit tests for the genesis validation helpers in app/routes/v1/access.py and
app/models/policy.py, using an in-memory Firestore double (see tests/fakes.py)
instead of a live database.

The pattern/authority/deconfliction helpers these tests also used to cover went
with the policy CRUD endpoints -- that surface is SQL now (`GRANT`/`REVOKE`/
`SHOW GRANTS ON`), and `opteryx_access` owns those rules for both.
"""

import pytest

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


@pytest.mark.parametrize(
    "pattern",
    [
        "public.*",
        "public.security",
        "personal.*",
        "personal.alice.dataset",
        "*.*",
        "*.information_schema.*",
        "analytics.information_schema.tables",
    ],
)
def test_reserved_patterns_are_rejected(pattern):
    with pytest.raises(ValueError):
        validate_pattern_does_not_target_reserved_resource(pattern)


@pytest.mark.parametrize("pattern", ["analytics.*", "analytics.sales.revenue", "opteryx.ops.billing"])
def test_ordinary_patterns_are_allowed(pattern):
    validate_pattern_does_not_target_reserved_resource(pattern)  # no raise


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

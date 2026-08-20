"""Unit tests for the policy-creation validation helpers in app/routes/v1/access.py
and app/models/policy.py, using an in-memory Firestore double (see tests/fakes.py)
instead of a live database.
"""

import pytest
from pydantic import ValidationError

from app.models.policy import CreatePolicyRequest
from app.models.policy import validate_pattern_does_not_target_reserved_resource
from app.models.policy import validate_wildcard_rule
from app.routes.v1.access import WILDCARD_PRINCIPAL
from app.routes.v1.access import _check_pattern_access
from app.routes.v1.access import _dataset_collection_and_name
from app.routes.v1.access import _find_policy_conflict
from app.routes.v1.access import _is_literal_segment
from app.routes.v1.access import _lookup_user_record
from app.routes.v1.access import _pattern_segments
from app.routes.v1.access import _resource_exists
from tests.fakes_access import FakeFirestore


# --- _pattern_segments / _is_literal_segment ---------------------------------


@pytest.mark.parametrize(
    "pattern,expected",
    [
        ("analytics", ("analytics", None, None)),
        ("analytics.*", ("analytics", "*", None)),
        ("analytics.sales.*", ("analytics", "sales", "*")),
        ("analytics.sales.revenue", ("analytics", "sales", "revenue")),
        ("analytics.sales.q1.extract", ("analytics", "sales", "q1.extract")),
    ],
)
def test_pattern_segments(pattern, expected):
    assert _pattern_segments(pattern) == expected


@pytest.mark.parametrize(
    "segment,expected",
    [
        (None, False),
        ("", False),
        ("*", False),
        ("sales?", False),
        ("[abc]", False),
        ("sales", True),
    ],
)
def test_is_literal_segment(segment, expected):
    assert _is_literal_segment(segment) is expected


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


def test_create_policy_request_rejects_reserved_pattern():
    with pytest.raises(ValidationError):
        CreatePolicyRequest(principal={"identity": "alice"}, role="reader", pattern="public.*")


def test_create_policy_request_allows_ordinary_pattern():
    req = CreatePolicyRequest(principal={"identity": "alice"}, role="reader", pattern="analytics.*")
    assert req.pattern == "analytics.*"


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


# --- _dataset_collection_and_name / _resource_exists -------------------------


def test_dataset_collection_and_name_uses_populated_fields():
    db = FakeFirestore()
    db.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    doc = next(db.collection_group("datasets").stream())
    assert _dataset_collection_and_name(doc) == ("sales", "revenue")


def test_dataset_collection_and_name_falls_back_to_path_when_fields_missing():
    # Mirrors real catalog data: `namespace`/`name` are frequently unset, and the
    # true values live in the Firestore path instead.
    db = FakeFirestore()
    db.seed("opteryx/ops/datasets/billing", {"workspace": "opteryx", "namespace": None, "name": None})
    doc = next(db.collection_group("datasets").stream())
    assert _dataset_collection_and_name(doc) == ("ops", "billing")


def test_resource_exists_true_for_wildcard_workspace_segment():
    db = FakeFirestore()
    assert _resource_exists(db, "*.sales.revenue") is True


def test_resource_exists_true_for_existing_fully_qualified_dataset():
    db = FakeFirestore()
    db.seed("analytics/sales/datasets/revenue", {"workspace": "analytics", "namespace": None, "name": None})
    assert _resource_exists(db, "analytics.sales.revenue") is True


def test_resource_exists_true_for_view():
    db = FakeFirestore()
    db.seed(
        "opteryx/ops/views/processed_billing",
        {"workspace": "opteryx", "namespace": None, "name": None},
    )
    assert _resource_exists(db, "opteryx.ops.processed_billing") is True


def test_resource_exists_true_for_broader_pattern_when_a_dataset_exists():
    db = FakeFirestore()
    db.seed("analytics/sales/datasets/revenue", {"workspace": "analytics", "namespace": None, "name": None})
    assert _resource_exists(db, "analytics.*") is True
    assert _resource_exists(db, "analytics.sales.*") is True


def test_resource_exists_false_for_unknown_workspace():
    db = FakeFirestore()
    db.seed("analytics/sales/datasets/revenue", {"workspace": "analytics", "namespace": None, "name": None})
    assert _resource_exists(db, "nonexistent.*") is False


def test_resource_exists_false_for_unknown_collection_or_dataset():
    db = FakeFirestore()
    db.seed("analytics/sales/datasets/revenue", {"workspace": "analytics", "namespace": None, "name": None})
    assert _resource_exists(db, "analytics.marketing.*") is False
    assert _resource_exists(db, "analytics.sales.nonexistent") is False


# --- _check_pattern_access (pre-existing, exercised for context) ------------


def test_check_pattern_access_true_when_owner_grant_covers_pattern():
    db = FakeFirestore()
    db.seed("analytics/$policies/access/p1", {"principal": "alice", "role": "owner", "pattern": "analytics.*"})
    assert _check_pattern_access(db, "analytics", "alice", "analytics.sales.revenue") is True


def test_check_pattern_access_false_when_no_covering_grant():
    db = FakeFirestore()
    db.seed("analytics/$policies/access/p1", {"principal": "alice", "role": "reader", "pattern": "analytics.*"})
    # reader isn't owner/admin -> cannot grant
    assert _check_pattern_access(db, "analytics", "alice", "analytics.sales.revenue") is False


def test_check_pattern_access_false_when_pattern_outside_authority():
    db = FakeFirestore()
    db.seed("billing/$policies/access/p1", {"principal": "alice", "role": "owner", "pattern": "billing.*"})
    assert _check_pattern_access(db, "billing", "alice", "ops.*") is False


# --- _find_policy_conflict ----------------------------------------------------


def test_find_policy_conflict_none_when_no_existing_policy():
    db = FakeFirestore()
    assert _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "reader") is None


def test_find_policy_conflict_exact_pattern_duplicate_always_blocks():
    db = FakeFirestore()
    db.seed(
        "analytics/$policies/access/p1",
        {"principal": "bob", "role": "reader", "pattern": "analytics.sales.revenue"},
    )
    # even requesting a *more* privileged role on the identical pattern is blocked --
    # the fix is to update/revoke the existing policy, not add a second one.
    conflict = _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "owner")
    assert conflict is not None
    assert "analytics.sales.revenue" in conflict


def test_find_policy_conflict_broader_grant_at_equal_or_higher_role_blocks():
    db = FakeFirestore()
    db.seed("analytics/$policies/access/p1", {"principal": "bob", "role": "owner", "pattern": "analytics.*"})
    # this is exactly the bug from the screenshot: bob is OWNER via the workspace,
    # granting him READER on a specific dataset is pure noise.
    conflict = _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "reader")
    assert conflict is not None

    # equal role on the narrower pattern is just as redundant
    conflict = _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "owner")
    assert conflict is not None


def test_find_policy_conflict_broader_grant_at_lower_role_allows_escalation():
    db = FakeFirestore()
    db.seed("analytics/$policies/access/p1", {"principal": "bob", "role": "reader", "pattern": "analytics.*"})
    # bob only has read at the workspace level -- granting him owner on one
    # specific dataset is a legitimate, additive elevation.
    assert _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "owner") is None


def test_find_policy_conflict_considers_wildcard_principal_grants():
    db = FakeFirestore()
    db.seed(
        "analytics/$policies/access/p1",
        {"principal": WILDCARD_PRINCIPAL, "role": "owner", "pattern": "analytics.*"},
    )
    conflict = _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "reader")
    assert conflict is not None


def test_find_policy_conflict_ignores_unrelated_patterns():
    db = FakeFirestore()
    db.seed("analytics/$policies/access/p1", {"principal": "bob", "role": "owner", "pattern": "marketing.*"})
    assert _find_policy_conflict(db, "analytics", "bob", "analytics.sales.revenue", "reader") is None

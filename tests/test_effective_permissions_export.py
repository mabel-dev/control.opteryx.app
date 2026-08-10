"""Tests for the effective-permissions CSV export endpoint, with authentication and
Firestore both faked out (see tests/fakes.py) so these run without live credentials.
"""

import csv
import io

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
    def _set(identity):
        service.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    service.dependency_overrides.pop(require_bearer_token, None)


@pytest.fixture
def audit_events(monkeypatch):
    captured = []

    def _capture(payload):
        if str(payload.get("event", "")).startswith("policy."):
            captured.append(payload)

    monkeypatch.setattr("app.routes.v1.access.logger.audit", _capture)
    return captured


def _rows(resp):
    return list(csv.DictReader(io.StringIO(resp.text)))


def test_export_rejects_non_owner(firestores, as_identity):
    catalogs = firestores["catalogs"]
    # bob is only an admin, not an owner
    catalogs.seed(
        "analytics/$policies/access/bob_admin",
        {"principal": "bob", "role": "admin", "pattern": "analytics.*"},
    )

    as_identity("bob")
    resp = client.get("/v1/access/workspace/analytics/effective-permissions.csv")
    assert resp.status_code == 403


def test_export_rejects_no_access(firestores, as_identity):
    as_identity("bob")
    resp = client.get("/v1/access/workspace/analytics/effective-permissions.csv")
    assert resp.status_code == 403


def test_export_resolves_wildcard_pattern_to_every_dataset(firestores, as_identity, audit_events):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/alice_owner",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/bob_reader",
        {
            "principal": "bob",
            "role": "reader",
            "pattern": "analytics.sales.*",
            "created_at": None,
            "updated_at": None,
            "updated_by": "alice",
        },
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    catalogs.seed(
        "analytics/sales/datasets/costs",
        {"workspace": "analytics", "namespace": "sales", "name": "costs"},
    )
    catalogs.seed(
        "analytics/ops/datasets/uptime",
        {"workspace": "analytics", "namespace": "ops", "name": "uptime"},
    )

    as_identity("alice")
    resp = client.get("/v1/access/workspace/analytics/effective-permissions.csv")

    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    assert 'filename="analytics-effective-permissions.csv"' in resp.headers["content-disposition"]

    rows = _rows(resp)
    # alice's wildcard owner grant covers all 3 datasets; bob's sales.* reader
    # grant covers only the 2 sales datasets -- 5 rows total, same policy_id
    # repeated once per dataset it covers.
    assert len(rows) == 5

    alice_datasets = {r["dataset"] for r in rows if r["principal"] == "alice"}
    assert alice_datasets == {"revenue", "costs", "uptime"}
    assert all(r["policy_id"] == "alice_owner" and r["role"] == "owner" for r in rows if r["principal"] == "alice")

    bob_datasets = {r["dataset"] for r in rows if r["principal"] == "bob"}
    assert bob_datasets == {"revenue", "costs"}
    assert all(r["collection"] == "sales" for r in rows if r["principal"] == "bob")

    for row in rows:
        assert row["workspace"] == "analytics"

    assert len(audit_events) == 1
    event = audit_events[0]
    assert event["event"] == "policy.effective_permissions_exported"
    assert event["actor"] == "alice"
    assert event["workspace"] == "analytics"
    assert event["row_count"] == 5


def test_export_omits_policies_that_cover_no_dataset(firestores, as_identity):
    catalogs = firestores["catalogs"]
    catalogs.seed(
        "analytics/$policies/access/alice_owner",
        {"principal": "alice", "role": "owner", "pattern": "analytics.*"},
    )
    catalogs.seed(
        "analytics/$policies/access/carol_reader",
        {"principal": "carol", "role": "reader", "pattern": "analytics.marketing.leads"},
    )
    catalogs.seed(
        "analytics/sales/datasets/revenue",
        {"workspace": "analytics", "namespace": "sales", "name": "revenue"},
    )
    # no "marketing.leads" dataset exists in the catalog

    as_identity("alice")
    resp = client.get("/v1/access/workspace/analytics/effective-permissions.csv")

    assert resp.status_code == 200
    rows = _rows(resp)
    assert all(r["principal"] != "carol" for r in rows)

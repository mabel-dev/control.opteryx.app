"""Regression tests: a handler that logs from inside an `except` block must
still return the response it intended.

Every one of these logging calls sits inside an exception handler, so a logger
that raises on the call - rather than merely dropping a line - discards the
error response the handler was about to return and serves the client a bare
500 instead. That cost this service two production incidents, both via a
logger this fleet no longer uses: orso's `GoogleLogger`, which `get_logger()`
returned whenever `K_SERVICE` was set, defined only
debug/info/warning/error/audit/alert and accepted a single argument, so
`logger.exception(...)` and `logger.error("...%s", x)` raised there and
nowhere else.

`app/logging_utils.py` replaced that logger with a stdlib one, so the specific
hazard is gone and the fixture that swapped a `GoogleLogger` in - along with
the test pinning its missing `.exception` - has been retired with the `orso`
dependency itself.

What remains is worth keeping on its own merit, and is what these tests now
assert: each handler that logs from an `except` block still answers with its
intended status - a 502 that names the unreachable dependency, or a listing
that drops the unreadable row rather than failing whole.
"""

from unittest.mock import patch

import pytest
import requests
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.routes.v1.members as members_routes
import app.routes.v1.workspaces as workspaces_routes
from app.auth.deps import require_bearer_token

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(members_routes.router)
app.include_router(workspaces_routes.router)

# `raise_server_exceptions=False` so an unhandled exception surfaces the way a
# real client sees it - a 500 response - rather than propagating into the test
# and failing with a traceback that obscures which status was actually served.
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_account(db, account_id="acct1", identity="bastian", role="billing_admin"):
    db.seed(
        f"billing_accounts/{account_id}",
        {"name": "Acme Corp", "status": "active", "member_min_age_ms": 86_400_000},
    )
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": "active"},
    )


def test_invite_member_reports_502_not_bare_500(monkeypatch, as_identity):
    """BILL-4: register.opteryx unreachable must name the dependency."""
    db = FakeFirestore()
    monkeypatch.setattr(members_routes, "_get_firestore_client", firestore_client_double(db))
    _seed_account(db)
    as_identity("bastian")

    with patch.object(
        members_routes.requests, "post", side_effect=requests.ConnectionError("no route to host")
    ):
        response = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "ginny", "email": "ginny@example.com", "role": "member"},
            headers={"Authorization": "Bearer token"},
        )

    assert response.status_code == 502, response.text
    assert "could not reach register.opteryx" in response.json()["detail"]


# There was a `test_create_workspace_reports_502_not_bare_500` here - the
# workspace-create counterpart of the register.opteryx test above. It patched
# `requests.post` to raise `ConnectionError` and asserted the handler answered
# 502 naming policy.opteryx rather than a bare 500.
#
# It has no subject any more: the genesis policy bootstrap is an in-process
# call in this service (`_bootstrap_genesis_policies` in
# `app/routes/v1/workspaces.py`), so there is no socket to fail and no
# unreachable dependency to name. The `except`-block logging hazard this file
# exists to police is still covered for that module by
# `test_list_workspaces_skips_unreadable_row_not_bare_500` below, which drives
# its remaining `log_exception` call site.
#
# The register.opteryx test above is untouched - that call is still over HTTP.


def test_list_workspaces_skips_unreadable_row_not_bare_500(monkeypatch, as_identity):
    """BILL-5: a failed catalog read drops the row and logs; it must not take
    the whole listing down with it."""
    db = FakeFirestore()
    monkeypatch.setattr(
        workspaces_routes, "_get_firestore_client", firestore_client_double(db)
    )
    # The listing's names come from the billing index in the catalogs
    # database, which `app.workspaces` opens with its own client.
    monkeypatch.setattr("app.workspaces._get_firestore_client", firestore_client_double(db))
    _seed_account(db)
    db.seed(
        "analytics/$billing/billing-account/current",
        {"account_id": "acct1", "workspace": "analytics", "since_ms": 1},
    )
    as_identity("bastian")

    def _boom(name, include_deleted=False):
        raise RuntimeError("catalogs database unreachable")

    monkeypatch.setattr(workspaces_routes, "build_catalog", _boom)

    response = client.get(
        "/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer token"}
    )

    assert response.status_code == 200, response.text
    assert response.json() == []

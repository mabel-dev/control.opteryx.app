"""Simple smoke tests for the account/commerce endpoints."""

import pytest
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.main import service

client = TestClient(service)


@pytest.fixture(autouse=True)
def _authenticated():
    """Stub authentication for this module only.

    This was a module-level assignment to `service.dependency_overrides` in
    billing.opteryx, where nothing else in that repo asserted on unauthenticated
    behaviour. In the merged service it leaks: `test_smoke_access.py` (from
    policy.opteryx) asserts 401 on the `/v1/access` routes, and a permanent
    override installed by whichever module imports first makes those requests
    authenticate successfully instead. Scoped with teardown so both suites can
    share a process.
    """
    service.dependency_overrides[require_bearer_token] = lambda: {
        "sub": "test-user",
        "token_type": "user",
    }
    yield
    service.dependency_overrides.pop(require_bearer_token, None)


def test_removed_routes_are_gone():
    """Charges moved to the OData surface and subscriptions were never implemented.

    Asserted rather than simply deleted: /v1/charges/{account} previously returned any
    account's data to any valid token, so its continued absence is worth a test.
    """
    assert client.get("/v1/charges/opteryx").status_code == 404
    assert client.get("/v1/subscriptions").status_code == 404
    assert client.post("/v1/subscriptions", json={}).status_code == 404


def test_unscoped_invoice_placeholders_are_gone():
    """Invoices belong to an account: `/v1/accounts/{id}/invoices`."""
    assert client.get("/v1/invoices").status_code == 404
    assert client.get("/v1/invoices/foo123").status_code == 404


def test_stripe_webhook_is_mounted():
    """Unsigned requests are refused, but the route exists - Stripe must be able to reach it."""
    assert client.post("/v1/stripe/webhook", content=b"{}").status_code != 404


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

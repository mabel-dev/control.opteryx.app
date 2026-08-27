"""Simple smoke tests for the policy service endpoints."""

import pytest
from fastapi.testclient import TestClient

from app.main import service

client = TestClient(service)


def test_health_endpoint():
    """`/health` reports whether the dependencies are reachable, not just that
    the process is up -- so the body carries the per-check results (or
    `"disabled"` when `HEALTH_DEPENDENCY_CHECKS=false`), and the status code is
    503 when one of them fails."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_liveness_endpoint_touches_nothing():
    """The ping, kept separate so a transient Firestore blip cannot get a busy
    instance killed mid-request."""
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_list_policies_requires_auth():
    """Test that the list policies endpoint requires authentication."""
    response = client.get("/v1/access/workspace/test-workspace")
    assert response.status_code == 401


def test_get_policy_requires_auth():
    """Test that the get policy endpoint requires authentication."""
    response = client.get("/v1/access/workspace/test-workspace/policies/test-policy")
    assert response.status_code == 401


def test_create_policy_requires_auth():
    """Test that the create policy endpoint requires authentication."""
    response = client.post(
        "/v1/access/workspace/test-workspace/policies",
        json={
            "principal": {"identity": "alice"},
            "role": "reader",
            "pattern": "analytics.*",
        },
    )
    assert response.status_code == 401


def test_update_policy_requires_auth():
    """Test that the update policy endpoint requires authentication."""
    response = client.put(
        "/v1/access/workspace/test-workspace/policies/alice",
        json={"role": "writer", "pattern": "analytics.sales.*"},
    )
    assert response.status_code == 401


def test_delete_policy_requires_auth():
    """Test that the delete policy endpoint requires authentication."""
    response = client.delete("/v1/access/workspace/test-workspace/policies/alice")
    assert response.status_code == 401


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

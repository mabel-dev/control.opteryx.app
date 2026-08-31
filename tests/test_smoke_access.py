"""Simple smoke tests for the service endpoints."""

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


def test_genesis_requires_auth():
    """Genesis is the only policy route left here -- CRUD is SQL now."""
    response = client.post(
        "/v1/access/workspace/test-workspace/genesis",
        json={"grants": [{"identity": "alice", "role": "owner"}]},
    )
    assert response.status_code == 401


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

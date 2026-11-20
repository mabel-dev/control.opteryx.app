"""Simple smoke tests for the service endpoints."""

import pytest
from fastapi.testclient import TestClient

from app.main import service
from app.routes import health as health_route

client = TestClient(service)


def test_health_endpoint(monkeypatch):
    """`/health` reports whether the dependencies are reachable, not just that
    the process is up -- so the body carries the per-check results (or
    `"disabled"` when `HEALTH_DEPENDENCY_CHECKS=false`), and the status code is
    503 when one of them fails.

    The probe result is STUBBED. This test used to call the real
    `preflight.readiness()`, which opens Secret Manager and Firestore: it
    passed on a laptop holding application default credentials and returned
    503 anywhere without them, so it would have failed on the first CI run
    while testing nothing about this service. What is worth asserting here is
    the wiring -- that a healthy probe becomes a 200 and the payload is passed
    through -- and that is exactly what a stub can say.
    """
    monkeypatch.setattr(
        health_route.preflight, "readiness", lambda: (True, {"status": "ok", "checks": "disabled"})
    )

    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_health_endpoint_is_503_when_a_dependency_is_unreachable(monkeypatch):
    """The half that matters operationally: an instance whose dependencies have
    gone away must stop claiming to be servable. Never exercised before, because
    the live probe it depended on was (on a developer laptop) always healthy."""
    monkeypatch.setattr(
        health_route.preflight,
        "readiness",
        lambda: (False, {"status": "unhealthy", "checks": {"firestore-clients": "failed"}}),
    )

    response = client.get("/health")
    assert response.status_code == 503
    assert response.json()["status"] == "unhealthy"


def test_liveness_endpoint_touches_nothing():
    """The ping, kept separate so a transient Firestore blip cannot get a busy
    instance killed mid-request."""
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_public_genesis_route_is_gone():
    """SEC-06 CTRL-2: the public genesis route let any token holder make
    themselves owner of any policy-less namespace, reserved ones included.
    Genesis now runs only in-process from `PUT /v1/workspaces/{name}`, behind
    that route's billing-admin and reserved-name checks. Nothing may be served
    under `/v1/access` at all; policy CRUD is SQL."""
    response = client.post(
        "/v1/access/workspace/xb500/genesis",
        json={"grants": [{"identity": "mallory", "role": "owner"}]},
    )
    assert response.status_code == 404

    paths = client.get("/openapi.json").json()["paths"]
    assert not [p for p in paths if p.startswith("/v1/access")]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

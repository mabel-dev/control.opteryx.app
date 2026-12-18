"""The platform maintenance switch as control.opteryx applies it.

`app.middleware.platform_mode` puts every request except an explicit exemption
list to `opteryx_shared_services.platform_mode.check`. These tests drive the
REAL shared module (its matrix, its cache) through a fake Firestore document,
so they fail if control's wiring and the shared matrix disagree - never a live
Firestore read (see `tests/conftest.py`).
"""

import pytest
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient
from opteryx_shared_services import platform_mode as pm

from app.main import service
from app.middleware.platform_mode import EXEMPT_PATHS
from app.middleware.platform_mode import PlatformModeMiddleware

client = TestClient(service)

REFUSING_MODES = [pm.READ_ONLY, pm.REJECT, pm.QUEUE]

# One route of each kind. Without a token, a request that gets PAST the gate is
# answered 401 by the route's auth dependency - which is how these tests tell
# "reached the route" from "refused by the gate" without any further fakes.
GET_ROUTE = "/v1/accounts"
POST_ROUTE = "/v1/accounts"


class _Snapshot:
    def __init__(self, data):
        self._data = data
        self.exists = data is not None

    def to_dict(self):
        return self._data


class _FakeFirestore:
    """Just enough of a client for `config/<env>` reads; `.field` is mutable."""

    def __init__(self):
        self.field = None  # the document's `platform_mode` map, or None
        self.reads = 0

    def collection(self, name):
        assert name == pm.COLLECTION
        return self

    def document(self, name):
        return self

    def get(self, timeout=None):
        self.reads += 1
        if self.field is None:
            return _Snapshot({"values": {}})
        return _Snapshot({"values": {}, pm.FIELD: self.field})


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def platform(monkeypatch):
    """Install a PlatformMode reading a fake document; returns (firestore, clock)."""
    firestore = _FakeFirestore()
    clock = _Clock()
    monkeypatch.delenv(pm.ENV_OVERRIDE, raising=False)
    monkeypatch.setattr(
        pm,
        "_default",
        pm.PlatformMode(
            environment="test",
            client_provider=lambda: firestore,
            clock=clock,
            promoted=lambda k, v: False,
        ),
    )
    return firestore, clock


def _set_mode(firestore, mode, reason=None):
    firestore.field = None if mode is None else {"mode": mode, "reason": reason}


def _allowed_origin():
    for middleware in service.user_middleware:
        if middleware.cls is CORSMiddleware:
            origins = middleware.kwargs["allow_origins"]
            return "https://opteryx.app" if origins == ["*"] else origins[0]
    raise AssertionError("CORSMiddleware is not installed")


# ---------------------------------------------------------------------------


def test_operational_allows_reads_and_writes(platform):
    firestore, _ = platform
    _set_mode(firestore, pm.OPERATIONAL)
    assert client.get(GET_ROUTE).status_code == 401
    assert client.post(POST_ROUTE, json={}).status_code == 401


def test_no_switch_set_is_operational(platform):
    firestore, _ = platform
    _set_mode(firestore, None)
    assert client.get(GET_ROUTE).status_code == 401


@pytest.mark.parametrize("mode", REFUSING_MODES)
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_refusing_modes_return_503_with_retry_after(platform, mode, method):
    firestore, _ = platform
    _set_mode(firestore, mode, reason="catalog migration")
    path = GET_ROUTE if method == "GET" else POST_ROUTE
    response = client.request(method, path, json={} if method == "POST" else None)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == str(pm.DEFAULT_RETRY_AFTER_SECONDS)
    assert response.json() == {"detail": f"{pm.MESSAGES[mode]} (catalog migration)"}


def test_retry_after_follows_until(platform):
    import datetime

    firestore, _ = platform
    until = datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(hours=1)
    firestore.field = {"mode": pm.REJECT, "until": until}
    response = client.get(GET_ROUTE)
    assert response.status_code == 503
    assert 3500 < int(response.headers["Retry-After"]) <= 3600


def test_every_method_is_gated(platform):
    firestore, _ = platform
    _set_mode(firestore, pm.REJECT)
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"):
        assert client.request(method, GET_ROUTE).status_code == 503, method


def test_exemption_list_is_exactly_this():
    # A change to the list should be a deliberate edit to this test too.
    assert EXEMPT_PATHS == {
        "/",
        "/health",
        "/health/live",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
        "/openapi.json",
    }


@pytest.mark.parametrize("mode", [pm.OPERATIONAL, *REFUSING_MODES])
def test_health_and_docs_stay_open_in_every_mode(platform, monkeypatch, mode):
    firestore, _ = platform
    _set_mode(firestore, mode)
    from app.preflight import preflight

    monkeypatch.setattr(preflight, "readiness", lambda: (True, {"status": "ok"}))
    for path in ("/health", "/health/live", "/docs", "/redoc", "/openapi.json"):
        response = client.get(path)
        assert response.status_code == 200, (mode, path, response.status_code)
    # The exempt paths never consult the switch at all.
    assert firestore.reads == 0


def test_prefix_of_an_exempt_path_is_not_exempt(platform):
    firestore, _ = platform
    _set_mode(firestore, pm.REJECT)
    assert client.get("/health/anything-else").status_code == 503
    assert client.get("/docs-but-not").status_code == 503


@pytest.mark.parametrize("mode", REFUSING_MODES)
def test_503_carries_cors_headers(platform, mode):
    firestore, _ = platform
    _set_mode(firestore, mode)
    origin = _allowed_origin()
    response = client.post(POST_ROUTE, json={}, headers={"Origin": origin})
    assert response.status_code == 503
    assert response.headers["access-control-allow-origin"] == origin
    assert response.headers["Retry-After"]


@pytest.mark.parametrize("mode", REFUSING_MODES)
def test_cors_preflight_is_not_gated(platform, mode):
    firestore, _ = platform
    _set_mode(firestore, mode)
    origin = _allowed_origin()
    response = client.options(
        POST_ROUTE,
        headers={"Origin": origin, "Access-Control-Request-Method": "POST"},
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    # A bare OPTIONS (no preflight headers) gets past the gate too.
    assert client.options(POST_ROUTE).status_code != 503


def test_gate_sits_inside_cors():
    # Starlette lists user_middleware outermost first.
    classes = [m.cls for m in service.user_middleware]
    assert classes.index(CORSMiddleware) < classes.index(PlatformModeMiddleware)


def test_mode_is_read_per_request(platform):
    firestore, clock = platform
    _set_mode(firestore, pm.OPERATIONAL)
    assert client.get(GET_ROUTE).status_code == 401

    # Thrown mid-run: the next request after the shared cache window sees it,
    # with no restart and no re-import.
    _set_mode(firestore, pm.REJECT)
    clock.now += pm.CACHE_TTL_SECONDS
    assert client.get(GET_ROUTE).status_code == 503

    # And turned off again.
    _set_mode(firestore, None)
    clock.now += pm.CACHE_TTL_SECONDS
    assert client.get(GET_ROUTE).status_code == 401


def test_check_is_called_on_every_request_with_the_right_operation(monkeypatch):
    calls = []
    modes = iter([None, pm.Refusal(mode=pm.REJECT, message="paused", retry_after_seconds=7)])

    def fake_check(service_name, operation):
        calls.append((service_name, operation))
        return next(modes)

    monkeypatch.setattr(pm, "check", fake_check)
    assert client.get(GET_ROUTE).status_code == 401
    response = client.post(POST_ROUTE, json={})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "7"
    assert response.json() == {"detail": "paused"}
    assert calls == [(pm.CONTROL, pm.READ), (pm.CONTROL, pm.WRITE)]


def test_env_override_refuses(platform, monkeypatch):
    firestore, _ = platform
    _set_mode(firestore, pm.OPERATIONAL)
    monkeypatch.setenv(pm.ENV_OVERRIDE, pm.READ_ONLY)
    assert client.get(GET_ROUTE).status_code == 503

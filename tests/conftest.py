"""Pytest configuration for control.opteryx.app tests."""

import os
import sys


def pytest_configure(config):
    # Ensure the package root is on sys.path so `from app.main import service` works
    root = os.path.dirname(os.path.dirname(__file__))
    if root not in sys.path:
        sys.path.insert(0, root)


# ---------------------------------------------------------------------------
# Hermeticity guard
# ---------------------------------------------------------------------------
#
# Every test in this suite is supposed to mock at the boundary: a fake
# Firestore from `tests/fakes.py`, a patched `requests`, an overridden auth
# dependency. Nothing is supposed to reach a live service.
#
# That was true by convention only. On a developer laptop with application
# default credentials -- which is every laptop that has ever run `make deploy`
# -- a test that forgets to patch `_get_firestore_client` does not fail. It
# silently opens a gRPC channel to the real `catalogs` database and reads
# production data. It was a *missing* database that surfaced this while these
# tests were being written; with the database present it would simply have
# passed, against production.
#
# So the convention is made mechanical here. Both fixtures are autouse and
# session-independent: a test that reaches a real boundary fails with a message
# naming what it should have patched, rather than quietly succeeding.
#
# CI has no credentials, so there a live call fails anyway -- but it fails as a
# timeout or an auth error somewhere deep in grpc, which is a much worse thing
# to debug than an assertion that says what happened.

import pytest


@pytest.fixture(autouse=True)
def no_live_firestore(monkeypatch):
    """Fail any test that constructs a real Firestore client.

    Patched at `google.cloud.firestore.Client`, which is where `app.core`
    resolves it, so a route that slips past a test's own patching of
    `_get_firestore_client` is still caught.
    """

    def _refuse(*args, **kwargs):
        raise AssertionError(
            "test tried to open a LIVE Firestore client "
            f"(database={kwargs.get('database', '(default)')!r}). "
            "Patch `_get_firestore_client` in the module under test -- see "
            "`tests.fakes.firestore_client_double`."
        )

    import google.cloud.firestore

    monkeypatch.setattr(google.cloud.firestore, "Client", _refuse)


@pytest.fixture(autouse=True)
def no_live_http(monkeypatch):
    """Fail any test that makes a real outbound HTTP request.

    `requests` is how this service talks to register.opteryx (member invites)
    and to the auth server's JWKS endpoint. Both are mocked in the tests that
    exercise them; this makes the ones that forget say so.

    Patched on `requests.adapters.HTTPAdapter.send`, the single point every
    `requests` call funnels through, so it catches `requests.get`, a bare
    `Session`, and anything a library builds on top of them -- while leaving
    tests free to patch `requests.get`/`requests.post` themselves, which is
    what most of them already do.
    """

    def _refuse(self, request, *args, **kwargs):
        raise AssertionError(
            f"test tried to make a LIVE HTTP request: {request.method} {request.url}. "
            "Patch the call site (e.g. `monkeypatch.setattr(module, 'requests', ...)`)."
        )

    import requests.adapters

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", _refuse)


@pytest.fixture(autouse=True)
def platform_mode_operational(monkeypatch):
    """Every request passes `app.middleware.platform_mode`, which asks
    `opteryx_shared_services.platform_mode` for the mode. Left alone, that would
    try the configuration client's Firestore channel. Swap in a reader whose
    document has no `platform_mode` field - a successful read of "no switch
    set", i.e. operational - and clear any `PLATFORM_MODE` override the shell
    happens to carry. `tests/test_platform_mode_gate.py` installs its own.
    """
    from opteryx_shared_services import platform_mode

    class _NoDocument:
        exists = False

        def to_dict(self):
            return None

    class _Client:
        def collection(self, name):
            return self

        def document(self, name):
            return self

        def get(self, timeout=None):
            return _NoDocument()

    monkeypatch.delenv(platform_mode.ENV_OVERRIDE, raising=False)
    monkeypatch.setattr(
        platform_mode,
        "_default",
        platform_mode.PlatformMode(
            environment="test", client_provider=_Client, promoted=lambda k, v: False
        ),
    )

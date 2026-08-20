"""Tests for `app/routes/v1/workspace_catalog.py` (binding CRUD).

Mounts the router on a small, self-contained FastAPI app (same pattern as
`test_workspaces_endpoints.py`), fakes governance Firestore with
`tests/fakes.py`'s `FakeFirestore`, and fakes the opteryx-catalog binding and
kms libraries with in-memory doubles (the installed opteryx-catalog may
pre-date them, which is exactly why the route imports them lazily).

Covers the Phase 5 verification matrix from opteryx-catalog's
WORKSPACE_CATALOG_RESOLUTION_PLAN.md: owner vs. non-owner vs.
unowned-workspace for PUT, GET redaction, DELETE reverting to native, and the
log-inspection test that a request body carrying a secret never reaches any
log line.
"""

import logging
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.workspace_catalog import router
import app.routes.v1.workspace_catalog as route_module

from tests.fakes import FakeFirestore

app = FastAPI()
app.include_router(router)

client = TestClient(app)

WS = "acme"
SECRET = "SENTINEL-RAW-SECRET"
KMS_KEY = "projects/p/locations/l/keyRings/r/cryptoKeys/k"


# ---------------------------------------------------------------------------
# Fakes / fixtures
# ---------------------------------------------------------------------------


class FakeBindingRecord:
    def __init__(self, **fields):
        self.kind = fields["kind"]
        self.config = fields.get("config") or {}
        self.auth_mode = fields.get("auth_mode", "ambient")
        self.ciphertext = fields.get("ciphertext")
        self.kms_key = fields.get("kms_key")
        self.inject_as = fields.get("inject_as")
        self.preserve_sql_case = fields.get("preserve_sql_case", False)
        self.version = fields.get("version", 1)
        self.updated_at_ms = fields.get("updated_at_ms", 1)
        self.updated_by = fields.get("updated_by", "someone")


class FakeBindingLib:
    """In-memory double of opteryx_catalog.binding's three functions."""

    def __init__(self):
        self.bindings = {}
        self.write_calls = []

    def read_catalog_binding(self, db, workspace):
        return self.bindings.get(workspace)

    def write_catalog_binding(self, db, workspace, **kwargs):
        # mimic the real writer's reserved-key rejection (InvalidCatalogBinding
        # subclasses ValueError)
        for reserved in ("workspace", "connector", "prefix"):
            if reserved in (kwargs.get("config") or {}):
                raise ValueError(f"catalog binding config must not contain ['{reserved}']")
        self.write_calls.append({"workspace": workspace, **kwargs})
        previous = self.bindings.get(workspace)
        version = (previous.version + 1) if previous else 1
        self.bindings[workspace] = FakeBindingRecord(version=version, **kwargs)
        return version

    def clear_catalog_binding(self, db, workspace):
        return self.bindings.pop(workspace, None) is not None


class FakeKmsLib:
    def __init__(self):
        self.encrypted = []

    def encrypt_secret(self, plaintext, kms_key):
        self.encrypted.append((plaintext, kms_key))
        return f"envelope({len(self.encrypted)})"


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(
        route_module, "_get_firestore_client", lambda database="(default)": fake
    )
    return fake


@pytest.fixture
def binding_lib(monkeypatch):
    lib = FakeBindingLib()
    monkeypatch.setattr(route_module, "_binding_lib", lambda: lib)
    return lib


@pytest.fixture
def kms_lib(monkeypatch):
    lib = FakeKmsLib()
    monkeypatch.setattr(route_module, "_kms_lib", lambda: lib)
    return lib


@pytest.fixture
def kms_configured(monkeypatch):
    monkeypatch.setattr(
        route_module,
        "get_config",
        lambda key, default=None: KMS_KEY if key == route_module.CATALOG_KMS_KEY_CONFIG else default,
    )


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_workspace(db, name=WS, members=None):
    members = members if members is not None else [
        {"identity": "olive", "role": "owner"},
        {"identity": "adam", "role": "admin"},
        {"identity": "wren", "role": "writer"},
    ]
    db.seed(f"workspaces/{name}", {"billing_account": "acct-1", "members": members})


ICEBERG_BODY = {
    "kind": "iceberg",
    "config": {"uri": "https://example", "auth": {"type": "google"}},
}


# ---------------------------------------------------------------------------
# PUT: the owner / non-owner / unowned matrix
# ---------------------------------------------------------------------------


def test_put_as_owner_binds(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY)
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["bound"] is True
    assert payload["kind"] == "iceberg"
    assert payload["version"] == 1
    stored = binding_lib.bindings[WS]
    assert stored.config["auth"] == {"type": "google"}  # nesting intact
    assert stored.auth_mode == "ambient"
    assert binding_lib.write_calls[0]["updated_by"] == "olive"


@pytest.mark.parametrize("identity", ["adam", "wren", "stranger"])
def test_put_as_non_owner_is_403(db, binding_lib, as_identity, identity):
    _seed_workspace(db)
    as_identity(identity)
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY)
    assert response.status_code == 403
    assert binding_lib.bindings == {}


def test_put_on_unowned_workspace_is_409(db, binding_lib, as_identity):
    _seed_workspace(db, members=[{"identity": "adam", "role": "admin"}])
    as_identity("adam")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY)
    assert response.status_code == 409
    assert "no owner" in response.json()["detail"]
    assert binding_lib.bindings == {}


def test_put_on_missing_workspace_is_404(db, binding_lib, as_identity):
    as_identity("olive")
    response = client.put("/v1/workspaces/nowhere/catalog", json=ICEBERG_BODY)
    assert response.status_code == 404


def test_put_unknown_kind_is_400(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json={"kind": "mabel"})
    assert response.status_code == 400
    assert "unknown catalog kind" in response.json()["detail"]


def test_put_reserved_config_key_is_400(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(
        f"/v1/workspaces/{WS}/catalog",
        json={"kind": "iceberg", "config": {"connector": "x"}},
    )
    assert response.status_code == 400
    assert binding_lib.bindings == {}


# ---------------------------------------------------------------------------
# PUT: stored credentials
# ---------------------------------------------------------------------------


def _stored_body(**overrides):
    body = {
        "kind": "iceberg",
        "config": {"uri": "https://example"},
        "auth": {"mode": "stored", "secret": SECRET, "inject_as": "token"},
    }
    body["auth"].update(overrides)
    return body


def test_stored_secret_is_encrypted_never_stored_raw(db, binding_lib, kms_lib, kms_configured, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=_stored_body())
    assert response.status_code == 200, response.text
    assert kms_lib.encrypted == [(SECRET, KMS_KEY)]
    stored = binding_lib.bindings[WS]
    assert stored.ciphertext == "envelope(1)"
    assert stored.kms_key == KMS_KEY
    assert stored.inject_as == "token"
    # the raw secret reached exactly one place: encrypt_secret
    assert SECRET not in str(binding_lib.write_calls)


def test_stored_without_secret_or_inject_is_400(db, binding_lib, kms_configured, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    for auth in ({"mode": "stored", "secret": SECRET}, {"mode": "stored", "inject_as": "token"}):
        response = client.put(
            f"/v1/workspaces/{WS}/catalog", json={"kind": "iceberg", "auth": auth}
        )
        assert response.status_code == 400


def test_stored_without_kms_config_is_501(db, binding_lib, kms_lib, as_identity, monkeypatch):
    monkeypatch.setattr(route_module, "get_config", lambda key, default=None: default)
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=_stored_body())
    assert response.status_code == 501
    assert kms_lib.encrypted == []


def test_ambient_with_secret_is_400(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(
        f"/v1/workspaces/{WS}/catalog",
        json={"kind": "iceberg", "auth": {"mode": "ambient", "secret": SECRET}},
    )
    assert response.status_code == 400
    assert "ambient" in response.json()["detail"]


# ---------------------------------------------------------------------------
# GET: redaction
# ---------------------------------------------------------------------------


def test_get_unbound_reports_native(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("adam")  # owner-or-admin tier
    response = client.get(f"/v1/workspaces/{WS}/catalog")
    assert response.status_code == 200
    assert response.json() == {"workspace": WS, "bound": False, "kind": "native"}


def test_get_bound_redacts_ciphertext(db, binding_lib, as_identity):
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(
        kind="iceberg",
        config={"uri": "https://example"},
        auth_mode="stored",
        ciphertext="SENTINEL-CIPHERTEXT",
        kms_key=KMS_KEY,
        inject_as="token",
        version=3,
    )
    as_identity("olive")
    response = client.get(f"/v1/workspaces/{WS}/catalog")
    assert response.status_code == 200
    payload = response.json()
    assert payload["auth"] == {"mode": "stored", "kms_key": KMS_KEY, "inject_as": "token"}
    assert "SENTINEL-CIPHERTEXT" not in response.text
    assert payload["version"] == 3


def test_get_as_plain_member_is_403(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("wren")
    assert client.get(f"/v1/workspaces/{WS}/catalog").status_code == 403


# ---------------------------------------------------------------------------
# DELETE: revert to native
# ---------------------------------------------------------------------------


def test_delete_reverts_to_native(db, binding_lib, as_identity):
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(kind="iceberg")
    as_identity("olive")
    response = client.delete(f"/v1/workspaces/{WS}/catalog")
    assert response.status_code == 200
    assert response.json() == {"workspace": WS, "bound": False, "kind": "native", "removed": True}
    assert binding_lib.bindings == {}
    # honest about a no-op
    assert client.delete(f"/v1/workspaces/{WS}/catalog").json()["removed"] is False


def test_delete_as_non_owner_is_403(db, binding_lib, as_identity):
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(kind="iceberg")
    as_identity("adam")
    assert client.delete(f"/v1/workspaces/{WS}/catalog").status_code == 403
    assert WS in binding_lib.bindings


# ---------------------------------------------------------------------------
# The log-inspection guarantee
# ---------------------------------------------------------------------------


def test_no_log_line_ever_carries_the_secret(db, binding_lib, kms_lib, kms_configured, as_identity, caplog):
    _seed_workspace(db)
    as_identity("olive")
    with caplog.at_level(logging.DEBUG):
        response = client.put(f"/v1/workspaces/{WS}/catalog", json=_stored_body())
    assert response.status_code == 200  # the request really went through
    assert SECRET not in caplog.text
    assert "envelope(" not in caplog.text  # nor the ciphertext

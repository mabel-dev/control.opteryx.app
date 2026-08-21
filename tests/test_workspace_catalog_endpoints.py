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

Phase 6's `POST .../catalog/sync` is covered at the bottom: the
owner/admin/outsider matrix (owner-or-admin, because the request carries no
secret), the 409 for an unbound workspace, and the unreachable-catalog paths,
which must leave the stored listing untouched.
"""

import logging
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.workspace_catalog import router
import app.routes.v1.workspace_catalog as route_module

from app.billing_accounts import ROLE_SERVICE_ACCOUNT
from tests.fakes import FakeFirestore

app = FastAPI()
app.include_router(router)

client = TestClient(app)

WS = "acme"
SECRET = "SENTINEL-RAW-SECRET"
DECRYPTED = b"SENTINEL-DECRYPTED-SECRET"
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
        self.listing_synced_at_ms = fields.get("listing_synced_at_ms")
        self.listing_count = fields.get("listing_count")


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
        self.decrypted = []

    def encrypt_secret(self, plaintext, kms_key):
        self.encrypted.append((plaintext, kms_key))
        return f"envelope({len(self.encrypted)})"

    def decrypt_secret(self, ciphertext, kms_key):
        self.decrypted.append((ciphertext, kms_key))
        return DECRYPTED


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


# ---------------------------------------------------------------------------
# POST .../catalog/sync - Phase 6
# ---------------------------------------------------------------------------


class FakeStubResult:
    def __init__(self, added, removed, total, synced_at_ms):
        self.added = added
        self.removed = removed
        self.total = total
        self.synced_at_ms = synced_at_ms


class FakeStubLib:
    """In-memory double of opteryx_catalog.stub_projection.

    Holds the projected listing so a test can assert an unreachable catalog
    left it exactly as it was - the promise the 502/504 wording makes.
    """

    def __init__(self):
        self.listings = {}
        self.calls = []

    def sync_stub_datasets(self, db, workspace, listing):
        listing = list(listing)
        self.calls.append((workspace, listing))
        previous = self.listings.get(workspace, [])
        self.listings[workspace] = listing
        added = len([entry for entry in listing if entry not in previous])
        removed = len([entry for entry in previous if entry not in listing])
        return FakeStubResult(added, removed, len(listing), 1_700_000_000_000)


class FakeMetastore:
    """A Tier-1-shaped external catalog: two namespaces, one of them nested."""

    NAMESPACES = ("interop", "interop.eu")
    TABLES = {
        "interop": ["interop.people", "interop.orders"],
        "interop.eu": ["interop.eu.people"],
    }

    def __init__(self, workspace, **config):
        self.workspace = workspace
        self.config = config

    def list_datasets(self, namespace):
        return list(self.TABLES.get(namespace, []))


class FakeCatalogHandle:
    """pyiceberg's own `list_namespaces(parent)` - children of one parent."""

    def list_namespaces(self, parent=()):
        parent = tuple(parent)
        return [
            tuple(ns.split("."))
            for ns in FakeMetastore.NAMESPACES
            if tuple(ns.split("."))[:-1] == parent
        ]


class FakePyicebergMetastore(FakeMetastore):
    """No `list_collections`, so the namespace walk falls to pyiceberg."""

    def __init__(self, workspace, **config):
        super().__init__(workspace, **config)
        self._catalog = FakeCatalogHandle()


class FakeListingMetastore(FakeMetastore):
    """A future opteryx-iceberg that enumerates namespaces itself."""

    def list_collections(self):
        return list(self.NAMESPACES)


EXPECTED_LISTING = [
    ("interop", "people"),
    ("interop", "orders"),
    ("interop", "eu.people"),
]


@pytest.fixture
def stub_lib(monkeypatch):
    lib = FakeStubLib()
    monkeypatch.setattr(route_module, "_stub_lib", lambda: lib)
    return lib


@pytest.fixture
def metastore(monkeypatch):
    def _install(cls=FakePyicebergMetastore):
        monkeypatch.setattr(route_module, "_iceberg_metastore_class", lambda: cls)
        return cls

    _install()
    return _install


def _bind(binding_lib, **overrides):
    overrides.setdefault("kind", "iceberg")
    binding_lib.bindings[WS] = FakeBindingRecord(**overrides)
    return binding_lib.bindings[WS]


def test_sync_as_owner_returns_the_ui_shape(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["workspace"] == WS
    assert payload["added"] == 3
    assert payload["removed"] == 0
    assert payload["total"] == 3
    assert payload["synced_at_ms"] == 1_700_000_000_000
    assert isinstance(payload["duration_ms"], int)


def test_sync_is_owner_or_admin_not_owner_only(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("adam")  # admin: carries no secret, so it is allowed
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200


@pytest.mark.parametrize("identity", ["wren", "stranger"])
def test_sync_as_outsider_is_403(db, binding_lib, stub_lib, metastore, as_identity, identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity(identity)
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 403
    assert stub_lib.calls == []


def test_sync_on_missing_workspace_is_404(db, binding_lib, stub_lib, metastore, as_identity):
    as_identity("olive")
    assert client.post("/v1/workspaces/nowhere/catalog/sync").status_code == 404


def test_sync_on_unbound_workspace_is_409(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == 409
    assert "listed by Opteryx already" in response.json()["detail"]
    assert stub_lib.calls == []


def test_sync_splits_nested_namespaces_left_anchored(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert stub_lib.calls[0][1] == EXPECTED_LISTING


def test_sync_uses_list_collections_when_the_library_has_it(
    db, binding_lib, stub_lib, metastore, as_identity
):
    metastore(FakeListingMetastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200
    assert stub_lib.calls[0][1] == EXPECTED_LISTING


def test_second_sync_reports_added_and_removed(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    class Shrunk(FakePyicebergMetastore):
        TABLES = {"interop": ["interop.people", "interop.invoices"], "interop.eu": []}

    metastore(Shrunk)
    payload = client.post(f"/v1/workspaces/{WS}/catalog/sync").json()
    assert (payload["added"], payload["removed"], payload["total"]) == (1, 2, 2)


# -- the catalog didn't answer ---------------------------------------------


def _install_failing_metastore(monkeypatch, exc):
    class Failing(FakePyicebergMetastore):
        def list_datasets(self, namespace):
            raise exc

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", lambda: Failing)


@pytest.mark.parametrize(
    "exc, expected",
    [
        (ConnectionError("no route to host"), 502),
        (TimeoutError("took too long"), 504),
    ],
)
def test_unreachable_catalog_leaves_the_stored_listing_unchanged(
    db, binding_lib, stub_lib, as_identity, monkeypatch, exc, expected
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")

    # a listing already on file, from a run that did reach the catalog
    stub_lib.listings[WS] = list(EXPECTED_LISTING)

    _install_failing_metastore(monkeypatch, exc)
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == expected
    assert "unchanged" in response.json()["detail"]
    assert stub_lib.calls == []
    assert stub_lib.listings[WS] == EXPECTED_LISTING


def test_missing_opteryx_iceberg_is_501(db, binding_lib, stub_lib, as_identity, monkeypatch):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")

    def _absent():
        raise route_module.HTTPException(status_code=501, detail="needs opteryx-iceberg")

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", _absent)
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 501
    assert stub_lib.calls == []


def test_missing_stub_library_is_501_before_the_catalog_is_billed(
    db, binding_lib, metastore, as_identity, monkeypatch
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")

    called = []

    class Counting(FakePyicebergMetastore):
        def list_datasets(self, namespace):
            called.append(namespace)
            return super().list_datasets(namespace)

    metastore(Counting)

    def _absent():
        raise route_module.HTTPException(status_code=501, detail="needs stub_projection")

    monkeypatch.setattr(route_module, "_stub_lib", _absent)
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 501
    assert called == []  # the customer's catalog was never contacted


def test_unknown_kind_cannot_be_refreshed(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib, kind="mabel")
    as_identity("olive")
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == 501
    assert stub_lib.calls == []


# -- stored credentials on the refresh path --------------------------------


def test_sync_injects_a_decrypted_credential_and_never_reveals_it(
    db, binding_lib, stub_lib, kms_lib, as_identity, monkeypatch, caplog
):
    _seed_workspace(db)
    _bind(
        binding_lib,
        config={"uri": "https://example"},
        auth_mode="stored",
        ciphertext="envelope(1)",
        kms_key=KMS_KEY,
        inject_as="auth.credential",
    )
    as_identity("olive")

    built = {}

    class Recording(FakePyicebergMetastore):
        def __init__(self, workspace, **config):
            super().__init__(workspace, **config)
            built["config"] = config

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", lambda: Recording)

    with caplog.at_level(logging.DEBUG):
        response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == 200, response.text
    assert built["config"]["auth"] == {"credential": DECRYPTED.decode()}
    assert DECRYPTED.decode() not in response.text
    assert DECRYPTED.decode() not in caplog.text


def test_sync_reports_a_failed_decrypt_without_material(
    db, binding_lib, stub_lib, metastore, as_identity, monkeypatch
):
    _seed_workspace(db)
    _bind(
        binding_lib,
        auth_mode="stored",
        ciphertext="envelope(1)",
        kms_key=KMS_KEY,
        inject_as="token",
    )
    as_identity("olive")

    class Broken:
        def decrypt_secret(self, ciphertext, kms_key):
            raise ValueError("bad tag")

    monkeypatch.setattr(route_module, "_kms_lib", lambda: Broken())
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == 502
    assert "unchanged" in response.json()["detail"]
    assert stub_lib.calls == []


# -- GET carries the freshness stamp ---------------------------------------


def test_get_reports_listing_freshness(db, binding_lib, as_identity):
    _seed_workspace(db)
    _bind(binding_lib, listing_synced_at_ms=1_700_000_000_000, listing_count=24)
    as_identity("adam")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["listing_synced_at_ms"] == 1_700_000_000_000
    assert payload["listing_count"] == 24


def test_get_reports_never_refreshed_as_nulls(db, binding_lib, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("adam")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["listing_synced_at_ms"] is None
    assert payload["listing_count"] is None


def test_get_degrades_when_the_library_predates_the_stamp(db, binding_lib, as_identity):
    _seed_workspace(db)
    record = _bind(binding_lib)
    del record.listing_synced_at_ms
    del record.listing_count
    as_identity("adam")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["listing_synced_at_ms"] is None
    assert payload["listing_count"] is None


# ---------------------------------------------------------------------------
# POST .../catalog/test and POST /v1/catalog-connections/test
#
# WORKSPACE-CATALOG-DESIGN.md 2.4. Two endpoints because the catalog choice is
# permanent: the primary test has to work BEFORE a workspace exists. Tier
# follows the secret - the draft test carries one (account member), the saved
# test carries nothing (owner-or-admin).
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    route_module._rate_calls.clear()
    yield
    route_module._rate_calls.clear()


@pytest.fixture
def probe_result(monkeypatch):
    """Pin the probe: these tests are about tiers, shapes and secrets."""
    seen = []

    def _set(result=None):
        outcome = result or {
            "ok": True,
            "checked": "namespaces_listed",
            "namespace_count": 2,
            "sample": ["interop", "sales"],
            "latency_ms": 12,
            "conclusive": True,
        }

        def _probe(kind, config, auth_mode, workspace):
            seen.append({"kind": kind, "config": config, "workspace": workspace})
            answer = dict(outcome)
            answer["conclusive"] = auth_mode != "ambient"
            return answer

        monkeypatch.setattr(route_module, "_probe_binding", _probe)
        return seen

    _set()
    _set.seen = seen
    return _set


def _seed_account_member(db, identity="olive", status="active", role="member"):
    db.seed(
        f"billing_accounts/acct-1/members/{identity}",
        {"identity": identity, "role": role, "status": status},
    )


DRAFT_BODY = {
    "kind": "iceberg",
    "config": {"uri": "https://catalog.example/iceberg/v1"},
    "auth": {"mode": "ambient"},
}


# --- the draft test: tier ---------------------------------------------------


def test_draft_test_allows_an_active_account_member(db, probe_result, as_identity):
    _seed_account_member(db)
    as_identity("olive")
    response = client.post("/v1/catalog-connections/test", json=DRAFT_BODY)
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True


def test_draft_test_refuses_a_caller_with_no_account(db, probe_result, as_identity):
    as_identity("stranger")
    assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 403
    assert probe_result.seen == []


def test_draft_test_refuses_an_inactive_member(db, probe_result, as_identity):
    _seed_account_member(db, status="invited")
    as_identity("olive")
    assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 403


def test_draft_test_refuses_a_service_account(db, probe_result, as_identity):
    """A machine identity holds a real active member row - that is what bills
    its usage - and must not reach a credential oracle."""
    _seed_account_member(db, identity="svc", role=ROLE_SERVICE_ACCOUNT)
    as_identity("svc")
    assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 403
    assert probe_result.seen == []


# --- the draft test: shape and secrets --------------------------------------


def test_ambient_is_reported_inconclusive(db, probe_result, as_identity):
    """Control and the worker are different service accounts, so a green tick
    on ambient proves the address and nothing about the engine's access."""
    _seed_account_member(db)
    as_identity("olive")
    body = client.post("/v1/catalog-connections/test", json=DRAFT_BODY).json()
    assert body["ok"] is True
    assert body["conclusive"] is False


def test_a_stored_test_is_conclusive_and_injects_the_secret(db, probe_result, as_identity):
    _seed_account_member(db)
    as_identity("olive")
    body = client.post(
        "/v1/catalog-connections/test",
        json={
            "kind": "iceberg",
            "config": {"uri": "https://catalog.example/iceberg/v1"},
            "auth": {"mode": "stored", "secret": SECRET, "inject_as": "auth.credential"},
        },
    )
    assert body.status_code == 200, body.text
    assert body.json()["conclusive"] is True
    # the secret reached the probe config and nothing else
    assert probe_result.seen[-1]["config"]["auth"] == {"credential": SECRET}


def test_a_failing_test_is_a_200_not_a_4xx(db, probe_result, as_identity):
    """The request succeeded; the CATALOG failed. Squeezing that into an HTTP
    status makes the caller guess whose 401 it was."""
    probe_result(
        {
            "ok": False,
            "error_code": "auth_failed",
            "upstream_status": 401,
            "latency_ms": 42,
            "conclusive": True,
        }
    )
    _seed_account_member(db)
    as_identity("olive")
    response = client.post("/v1/catalog-connections/test", json=DRAFT_BODY)
    assert response.status_code == 200
    assert response.json()["error_code"] == "auth_failed"
    assert response.json()["upstream_status"] == 401


def test_draft_test_never_logs_the_secret(db, probe_result, as_identity, caplog):
    _seed_account_member(db)
    as_identity("olive")
    with caplog.at_level(logging.DEBUG):
        response = client.post(
            "/v1/catalog-connections/test",
            json={
                "kind": "iceberg",
                "config": {"uri": "https://catalog.example/iceberg/v1"},
                "auth": {"mode": "stored", "secret": SECRET, "inject_as": "token"},
            },
        )
    assert response.status_code == 200
    assert SECRET not in caplog.text
    assert SECRET not in response.text
    # nor the address, which the audit line deliberately omits
    assert "catalog.example" not in caplog.text


def test_ambient_with_a_secret_is_rejected(db, probe_result, as_identity):
    _seed_account_member(db)
    as_identity("olive")
    response = client.post(
        "/v1/catalog-connections/test",
        json={"kind": "iceberg", "auth": {"mode": "ambient", "secret": SECRET}},
    )
    assert response.status_code == 400
    assert probe_result.seen == []


def test_an_unknown_kind_is_reported_as_unsupported(db, as_identity, monkeypatch):
    _seed_account_member(db)
    as_identity("olive")
    response = client.post("/v1/catalog-connections/test", json={"kind": "mabel"})
    assert response.status_code == 200
    assert response.json()["error_code"] == "unsupported"


# --- rate limiting ----------------------------------------------------------


def test_the_draft_test_is_rate_limited(db, probe_result, as_identity):
    """It answers "does this secret work" for an arbitrary address; a cap is
    not optional on that."""
    _seed_account_member(db)
    as_identity("olive")
    for _ in range(route_module.TEST_RATE_LIMIT):
        assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 200
    blocked = client.post("/v1/catalog-connections/test", json=DRAFT_BODY)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"]


def test_the_rate_limit_is_per_caller(db, probe_result, as_identity):
    _seed_account_member(db, identity="olive")
    _seed_account_member(db, identity="wren")
    as_identity("olive")
    for _ in range(route_module.TEST_RATE_LIMIT):
        client.post("/v1/catalog-connections/test", json=DRAFT_BODY)
    assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 429

    as_identity("wren")  # someone else's budget is untouched
    assert client.post("/v1/catalog-connections/test", json=DRAFT_BODY).status_code == 200


# --- the saved test ---------------------------------------------------------


def test_saved_test_is_owner_or_admin(db, binding_lib, probe_result, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    for identity in ("olive", "adam"):
        as_identity(identity)
        assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 200


@pytest.mark.parametrize("identity", ["wren", "stranger"])
def test_saved_test_refuses_an_outsider(db, binding_lib, probe_result, as_identity, identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity(identity)
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 403
    assert probe_result.seen == []


def test_saved_test_on_an_unbound_workspace_is_409(db, binding_lib, probe_result, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    response = client.post(f"/v1/workspaces/{WS}/catalog/test")
    assert response.status_code == 409
    assert probe_result.seen == []


def test_saved_test_decrypts_the_stored_credential(
    db, binding_lib, probe_result, kms_lib, as_identity, caplog
):
    _seed_workspace(db)
    _bind(
        binding_lib,
        config={"uri": "https://catalog.example/iceberg/v1"},
        auth_mode="stored",
        ciphertext="envelope(1)",
        kms_key=KMS_KEY,
        inject_as="token",
    )
    as_identity("adam")
    with caplog.at_level(logging.DEBUG):
        response = client.post(f"/v1/workspaces/{WS}/catalog/test")
    assert response.status_code == 200, response.text
    assert probe_result.seen[-1]["config"]["token"] == DECRYPTED.decode()
    assert response.json()["conclusive"] is True
    assert DECRYPTED.decode() not in caplog.text
    assert DECRYPTED.decode() not in response.text


def test_an_undecryptable_credential_is_a_failed_test_not_a_500(
    db, binding_lib, probe_result, as_identity, monkeypatch
):
    _seed_workspace(db)
    _bind(binding_lib, auth_mode="stored", ciphertext="x", kms_key=KMS_KEY, inject_as="token")
    as_identity("olive")

    class Broken:
        def decrypt_secret(self, ciphertext, kms_key):
            raise ValueError("bad tag")

    monkeypatch.setattr(route_module, "_kms_lib", lambda: Broken())
    response = client.post(f"/v1/workspaces/{WS}/catalog/test")
    assert response.status_code == 200
    assert response.json() == {
        "ok": False,
        "error_code": "auth_failed",
        "upstream_status": None,
        "latency_ms": 0,
        "conclusive": True,
    }
    assert probe_result.seen == []


def test_saved_test_carries_no_body_and_needs_none(db, binding_lib, probe_result, as_identity):
    """It tests what is SAVED, which is what makes it owner-or-admin."""
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("adam")
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 200

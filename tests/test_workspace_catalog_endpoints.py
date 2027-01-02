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
owner/non-owner/outsider matrix, the 409 for an unbound workspace, and the
unreachable-catalog paths, which must leave the stored listing untouched.

These routes are owner-only, and a caller who is not an owner gets 404 rather
than 403 -- a 403 would confirm the workspace exists to anyone holding a token.
A non-owner member and a total stranger must therefore be indistinguishable.
"""

import copy
import logging
import sys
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
        self.google_service_account = fields.get("google_service_account")


class FakeBindingLib:
    """In-memory double of opteryx_catalog.binding's functions."""

    GOOGLE_SERVICE_ACCOUNT_PROPERTY = "google-service-account"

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

    def set_google_service_account(self, db, workspace, email):
        db.collection(workspace).document("$properties").update(
            {self.GOOGLE_SERVICE_ACCOUNT_PROPERTY: email}
        )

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

    # Workspace existence is `$properties` in the catalogs database, read
    # through `app.workspaces.read_catalog_properties` - which opens its own
    # client, so it is pointed at the same fake here rather than at whatever
    # project the environment names.
    def _read_catalog_properties(name):
        snap = fake.collection(name).document("$properties").get()
        return (snap.to_dict() or {}) if snap.exists else None

    monkeypatch.setattr(route_module, "read_catalog_properties", _read_catalog_properties)
    monkeypatch.setattr("app.workspaces._get_firestore_client", lambda database=None: fake)
    monkeypatch.setattr(
        route_module.workspace_google_accounts,
        "create",
        lambda workspace: f"ws-made-for-{workspace}@accounts.iam.gserviceaccount.com",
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
        {"identity": "adam", "role": "reader"},
        {"identity": "wren", "role": "writer"},
    ]
    # What makes the workspace EXIST: its `$properties` document in the
    # catalogs database. No billing record anywhere - these routes no longer
    # read one, and a workspace that bills to nobody is a legitimate one.
    db.seed(f"{name}/$properties", {"billing-account-id": "acct-1", "timestamp-ms": 1})

    # These routes authorize from LIVE access grants, and the unowned-workspace
    # 409 is asked of the same grants - not of a `members` array written once
    # at creation, which is the snapshot nothing updates.
    for member in members:
        db.seed(
            f"{name}/$policies/access/seed-{member['identity']}",
            {
                "principal": member["identity"],
                "role": member["role"],
                "pattern": f"{name}.*",
            },
        )


# Google auth: opteryx-iceberg only presents Opteryx's identity to BigLake.
ICEBERG_BODY = {
    "kind": "iceberg",
    "config": {
        "uri": "https://biglake.googleapis.com/iceberg/v1/restcatalog",
        "auth": {"type": "google"},
    },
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
def test_put_as_non_owner_is_404(db, binding_lib, as_identity, identity):
    _seed_workspace(db)
    as_identity(identity)
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY)
    assert response.status_code == 404
    assert binding_lib.bindings == {}


def test_authority_follows_live_grants_not_the_creation_snapshot(db, binding_lib, as_identity):
    """Who may rebind is whoever holds an owner grant NOW - the same live grants
    `/v1/access` issues and revokes - not whoever was named the day the
    workspace was created. A revoked owner is refused; a newly granted one is
    admitted.

    nadia is granted before olive is revoked so the workspace keeps an owner
    throughout: with no owner at all the route answers 409 (unowned workspaces
    cannot be bound - see test_put_on_unowned_workspace_is_409), which is a
    different fact from the one this test is about."""
    _seed_workspace(db)

    # a newly granted owner, made after the workspace was.
    db.seed(
        f"{WS}/$policies/access/new-owner",
        {"principal": "nadia", "role": "owner", "pattern": f"{WS}.*"},
    )
    # olive's owner grant is revoked.
    del db._store[f"{WS}/$policies/access/seed-olive"]

    as_identity("olive")
    assert client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY).status_code == 404

    as_identity("nadia")
    assert client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY).status_code == 200


def test_owner_of_one_collection_cannot_rebind_the_workspace(db, binding_lib, as_identity):
    """Rebinding redefines where EVERY dataset in the workspace comes from, so it
    takes ownership of the whole workspace - not an owner grant on some corner
    of it."""
    _seed_workspace(db, members=[{"identity": "olive", "role": "owner"}])
    db.seed(
        f"{WS}/$policies/access/narrow",
        {"principal": "pim", "role": "owner", "pattern": f"{WS}.billing.*"},
    )
    as_identity("pim")
    assert client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY).status_code == 404
    assert binding_lib.bindings == {}


def test_put_on_unowned_workspace_is_409(db, binding_lib, as_identity):
    _seed_workspace(db, members=[{"identity": "adam", "role": "reader"}])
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
# PUT: the Iceberg allow-list is enforced at write time
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        # SEC-06: code execution through pyiceberg's custom auth manager
        {
            "uri": "https://example",
            "auth": {"type": "custom", "impl": "subprocess.Popen", "custom": {"args": ["id"]}},
        },
        # SEC-06: Opteryx's own Google token sent to an address the tenant chose
        {"uri": "https://attacker.example/", "auth": {"type": "google"}},
        {"uri": "http://169.254.169.254/computeMetadata/v1/"},
        {"uri": "https://example", "py-io-impl": "subprocess.getoutput"},
        {"uri": "https://example", "catalog_type": "sql"},
    ],
)
def test_an_iceberg_binding_outside_the_allow_list_is_400_and_not_stored(
    db, binding_lib, as_identity, config
):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(
        f"/v1/workspaces/{WS}/catalog", json={"kind": "iceberg", "config": config}
    )
    assert response.status_code == 400, response.text
    assert response.json()["detail"].startswith("opteryx-iceberg:")
    assert binding_lib.bindings == {}


def test_preserve_sql_case_on_an_iceberg_binding_is_400_and_not_stored(db, binding_lib, as_identity):
    """The worker does not pass the flag to an Iceberg catalog, so a stored
    True would be a setting that silently does nothing."""
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(
        f"/v1/workspaces/{WS}/catalog", json={**ICEBERG_BODY, "preserve_sql_case": True}
    )
    assert response.status_code == 400, response.text
    assert "preserve_sql_case" in response.json()["detail"]
    assert binding_lib.bindings == {}


@pytest.mark.parametrize("access", ["read", "read_write", None])
def test_access_in_an_iceberg_binding_is_400_and_not_stored(db, binding_lib, as_identity, access):
    """Whether Opteryx may write is the workspace's `writes` property, and nowhere else."""
    _seed_workspace(db)
    as_identity("olive")
    body = {**ICEBERG_BODY, "config": {**ICEBERG_BODY["config"], "access": access}}
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 400, response.text
    assert "ALTER WORKSPACE <workspace> SET writes TO ON|OFF" in response.json()["detail"]
    assert binding_lib.bindings == {}


def test_a_credential_cannot_be_injected_as_access(
    db, binding_lib, kms_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=_stored_body(inject_as="access"))
    assert response.status_code == 400, response.text
    assert binding_lib.bindings == {}


def test_a_stored_credential_is_checked_where_it_will_be_injected(
    db, binding_lib, kms_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(
        f"/v1/workspaces/{WS}/catalog", json=_stored_body(inject_as="header.Authorization")
    )
    assert response.status_code == 400, response.text
    assert "not allowed" in response.json()["detail"]
    assert binding_lib.bindings == {}
    # the stand-in value is checked, never the secret
    assert SECRET not in response.text


def test_the_documented_polaris_binding_is_accepted(
    db, binding_lib, kms_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    as_identity("olive")
    config = {
        "catalog_type": "rest",
        "uri": "https://polaris.example.com/api/catalog",
        "oauth2-server-uri": "https://polaris.example.com/api/catalog/v1/oauth/tokens",
        "warehouse": "opteryx_fixture",
        "scope": "PRINCIPAL_ROLE:ALL",
        "header.X-Iceberg-Access-Delegation": "",
    }
    body = {
        "kind": "iceberg",
        "config": config,
        "auth": {"mode": "stored", "secret": SECRET, "inject_as": "credential"},
    }
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 200, response.text
    assert binding_lib.bindings[WS].config == config


# ---------------------------------------------------------------------------
# GET: redaction
# ---------------------------------------------------------------------------


def test_get_unbound_reports_native(db, binding_lib, as_identity):
    _seed_workspace(db)
    as_identity("olive")  # owner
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


@pytest.mark.parametrize("identity", ["olive", "wren", "adam"])  # owner, writer, reader
@pytest.mark.parametrize("allowed", [True, False])
def test_get_tells_everyone_whether_writes_are_allowed(
    db, binding_lib, as_identity, identity, allowed
):
    _seed_workspace(db)
    record = FakeBindingRecord(kind="iceberg", config={"uri": "https://example"})
    record.allow_writes = allowed
    binding_lib.bindings[WS] = record
    as_identity(identity)
    assert client.get(f"/v1/workspaces/{WS}/catalog").json()["writes"] is allowed


@pytest.mark.parametrize("identity", ["olive", "adam"])  # owner, reader
@pytest.mark.parametrize(
    "kind, config, supported",
    [
        ("iceberg", {"uri": "https://example"}, True),
        ("iceberg", {"aws": {"region": "us-east-1"}}, False),
        ("postgres", {"host": "db.example"}, None),
    ],
)
def test_get_tells_everyone_whether_writes_are_supported(
    db, binding_lib, as_identity, identity, kind, config, supported
):
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(kind=kind, config=config)
    as_identity(identity)
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["writes_supported"] is supported


def test_get_says_so_when_it_cannot_tell_whether_writes_are_allowed(db, binding_lib, as_identity):
    """An opteryx-catalog that predates the property: null, never a guessed `false`."""
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(kind="iceberg")
    as_identity("olive")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert "writes" in payload and payload["writes"] is None


def test_get_reports_no_writes_setting_for_another_kind(db, binding_lib, as_identity):
    _seed_workspace(db)
    record = FakeBindingRecord(kind="postgres", config={"host": "db.example"})
    record.allow_writes = False
    binding_lib.bindings[WS] = record
    as_identity("olive")
    assert client.get(f"/v1/workspaces/{WS}/catalog").json()["writes"] is None


@pytest.mark.parametrize("name", ["personal"])
def test_get_reports_reserved_workspaces_as_native(db, binding_lib, as_identity, name):
    """`personal` answers, for anyone. (`public` is not reserved: it is an
    ordinary workspace and takes the ordinary path.)

    Its access is decided by `implicit_grants`, never by a stored policy -
    `validate_pattern` refuses to write one naming it - so the ownership
    check every other route here uses can never pass, and before this it
    404'd for every caller including its own owner. The UI's catalog-mark
    fallback reads a 404 as "not looked up yet" and never caches it, so the
    name was re-requested on every page load, forever.
    """
    as_identity("wren")  # no grant anywhere; the point is that it does not matter
    response = client.get(f"/v1/workspaces/{name}/catalog")
    assert response.status_code == 200
    assert response.json() == {"workspace": name, "bound": False, "kind": "native"}


def test_reserved_workspaces_answer_identically_to_any_other_unbound_one(
    db, binding_lib, as_identity
):
    """Byte-identical but for the name, so no client needs a special case."""
    _seed_workspace(db)
    as_identity("olive")  # owner of WS
    ordinary = client.get(f"/v1/workspaces/{WS}/catalog").json()
    reserved = client.get("/v1/workspaces/personal/catalog").json()
    assert ordinary == {**reserved, "workspace": WS}


def test_get_reserved_does_not_consult_the_binding_store(db, binding_lib, as_identity):
    """A constant, not a lookup: nothing is read and nothing is authorized.

    Guards the reason this is safe to answer unauthenticated-of-grants - if it
    ever started reading a real binding, the missing authority check would
    become a disclosure rather than a fixed string.
    """
    binding_lib.bindings["personal"] = FakeBindingRecord(
        kind="iceberg",
        config={"uri": "https://should-never-be-read"},
        auth_mode="stored",
        ciphertext="SENTINEL-CIPHERTEXT",
        kms_key=KMS_KEY,
    )
    as_identity("wren")
    response = client.get("/v1/workspaces/personal/catalog")
    assert response.json() == {"workspace": "personal", "bound": False, "kind": "native"}
    assert "should-never-be-read" not in response.text
    assert "SENTINEL-CIPHERTEXT" not in response.text


@pytest.mark.parametrize("name", ["personal"])
def test_reserved_workspaces_still_cannot_be_bound(db, binding_lib, as_identity, name):
    """The READ is a constant; the WRITE stays refused. These are Opteryx
    storage and rebinding one is not on offer, so the mutation routes keep
    answering the way they did."""
    as_identity("wren")
    body = {"kind": "iceberg", "config": {"uri": "https://example"}, "auth": {"mode": "ambient"}}
    assert client.put(f"/v1/workspaces/{name}/catalog", json=body).status_code == 404
    assert client.delete(f"/v1/workspaces/{name}/catalog").status_code == 404


def test_get_as_a_reader_is_allowed_with_the_address_redacted(db, binding_lib, as_identity):
    """A reader sees WHAT backs the workspace, never HOW to reach it.

    Which catalog a workspace is on is part of what the workspace is - it
    decides what a reader can do with it - and the account listing has always
    reported the same facts to any active member of the paying account. Gating
    the per-workspace read on whole-workspace ownership refused every reader
    the workspace had, and every workspace with no owner at all.

    What stays owner-only is the part that can address the far end: `config`
    (host/port/user/dbname) and the KMS key wrapping the password.
    """
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(
        kind="postgres",
        config={"host": "db.internal", "user": "avnadmin", "port": 10067},
        auth_mode="stored",
        ciphertext="SENTINEL-CIPHERTEXT",
        kms_key=KMS_KEY,
        inject_as="password",
        version=7,
    )
    as_identity("adam")  # reader
    response = client.get(f"/v1/workspaces/{WS}/catalog")

    assert response.status_code == 200
    payload = response.json()
    # The facts a reader is entitled to.
    assert payload["bound"] is True
    assert payload["kind"] == "postgres"
    assert payload["version"] == 7
    assert payload["auth"]["mode"] == "stored"
    # The address, withheld.
    assert payload["config"] is None
    assert payload["auth"]["kms_key"] is None
    assert payload["auth"]["inject_as"] is None
    assert payload["updated_by"] is None
    assert "db.internal" not in response.text
    assert "avnadmin" not in response.text
    assert KMS_KEY not in response.text
    assert "SENTINEL-CIPHERTEXT" not in response.text


def test_get_as_a_writer_is_allowed_too(db, binding_lib, as_identity):
    """Writer reads like a reader here - the split is owner vs not, because
    what is withheld is credentials-adjacent rather than write-gated."""
    _seed_workspace(db)
    as_identity("wren")  # writer
    assert client.get(f"/v1/workspaces/{WS}/catalog").status_code == 200


def test_get_keeps_one_shape_for_owner_and_reader(db, binding_lib, as_identity):
    """Same keys either way, so no client branches on which it is holding."""
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(
        kind="iceberg", config={"uri": "https://example"}, auth_mode="ambient"
    )
    as_identity("olive")
    owner_view = client.get(f"/v1/workspaces/{WS}/catalog").json()
    as_identity("adam")
    reader_view = client.get(f"/v1/workspaces/{WS}/catalog").json()

    assert owner_view.keys() == reader_view.keys()
    assert owner_view["auth"].keys() == reader_view["auth"].keys()
    assert owner_view["config"] == {"uri": "https://example"}
    assert reader_view["config"] is None


def test_get_with_no_grant_at_all_is_still_404(db, binding_lib, as_identity):
    """The widening is to READERS, not to everyone. A caller holding no grant
    on this workspace is told nothing - the same 404 a non-existent name gets,
    so these routes stay useless as a workspace-name oracle."""
    _seed_workspace(db)
    as_identity("stranger-with-a-valid-token")
    assert client.get(f"/v1/workspaces/{WS}/catalog").status_code == 404


def test_mutations_remain_owner_only(db, binding_lib, as_identity):
    """Reading widened; changing did not."""
    _seed_workspace(db)
    as_identity("adam")  # reader
    assert client.put(f"/v1/workspaces/{WS}/catalog", json=ICEBERG_BODY).status_code == 404
    assert client.delete(f"/v1/workspaces/{WS}/catalog").status_code == 404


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


def test_delete_as_non_owner_is_404(db, binding_lib, as_identity):
    _seed_workspace(db)
    binding_lib.bindings[WS] = FakeBindingRecord(kind="iceberg")
    as_identity("adam")
    assert client.delete(f"/v1/workspaces/{WS}/catalog").status_code == 404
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
    def __init__(self, added, removed, updated, total, synced_at_ms):
        self.added = added
        self.removed = removed
        self.updated = updated
        self.total = total
        self.synced_at_ms = synced_at_ms


class FakeStubLib:
    """In-memory double of opteryx_catalog.stub_projection.

    Holds the projected listing so a test can assert an unreachable catalog
    left it exactly as it was - the promise the 502/504 wording makes.
    """

    RETAIN_DETAIL = "retain-detail"

    def __init__(self):
        self.listings = {}
        self.calls = []

    def sync_stub_datasets(self, db, workspace, listing):
        listing = list(listing)
        self.calls.append((workspace, listing))
        previous = self.listings.get(workspace, [])
        self.listings[workspace] = listing
        names = {(entry[0], entry[1]) for entry in listing}
        previous_names = {(entry[0], entry[1]) for entry in previous}
        added = len(names - previous_names)
        removed = len(previous_names - names)
        updated = len(
            [
                entry
                for entry in listing
                if (entry[0], entry[1]) in previous_names and entry not in previous
            ]
        )
        return FakeStubResult(added, removed, updated, len(names), 1_700_000_000_000)


class FakeColumn:
    """Attribute-shaped like opteryx_catalog's SchemaColumn."""

    def __init__(self, name, type, id=None, nullable=True, precision=None, scale=None):
        self.name = name
        self.type = type
        self.id = id
        self.nullable = nullable
        self.element_type = None
        self.precision = precision
        self.scale = scale


class FakeDataset:
    """What load_dataset hands back: a schema, a snapshot, and data files."""

    COLUMNS = (
        FakeColumn("user_id", "BIGINT", id=1, nullable=False),
        FakeColumn("country", "VARCHAR", id=2),
    )
    SUMMARY = {
        "total-records": "1200",
        "total-data-files": "2",
        "total-files-size": "1900",
        "total-position-deletes": "7",
    }
    LAST_UPDATED_MS = 1_755_000_000_000
    # Iceberg spells a sort field by source-id and a direction enum; the
    # partition spec names its fields.
    SORT_FIELDS = (
        types.SimpleNamespace(
            source_id=2,
            direction=types.SimpleNamespace(value="desc"),
            transform="identity",
        ),
    )
    PARTITION_FIELDS = (types.SimpleNamespace(name="country"),)

    def __init__(self, identifier):
        self.identifier = identifier

    @property
    def metadata(self):
        return types.SimpleNamespace(
            current_snapshot=lambda: types.SimpleNamespace(summary=dict(self.SUMMARY)),
            last_updated_ms=self.LAST_UPDATED_MS,
            default_sort_order_id=1,
            sort_orders=[types.SimpleNamespace(order_id=1, fields=list(self.SORT_FIELDS))],
            default_spec_id=0,
            partition_specs=[
                types.SimpleNamespace(spec_id=0, fields=list(self.PARTITION_FIELDS))
            ],
        )

    def schema(self):
        return types.SimpleNamespace(columns=list(self.COLUMNS))

    def snapshot(self):
        # opteryx-iceberg's has no counter for delete files; only the metadata's does.
        summary = {k: v for k, v in self.SUMMARY.items() if "deletes" not in k}
        return types.SimpleNamespace(summary=summary, timestamp_ms=self.LAST_UPDATED_MS)

    def scan(self):
        # Reading manifests is what the projection deliberately does NOT do:
        # it costs a read per table, scales with a table's file count, and
        # nothing in the product consumes the min/max it would yield. Every
        # sync test in this file inherits this guard, so reintroducing the
        # manifest tier by accident fails loudly rather than quietly costing
        # a customer money on every refresh.
        raise AssertionError("catalog sync must not read manifests")


class FakeMetastore:
    """A Tier-1-shaped external catalog: two namespaces, one of them nested."""

    NAMESPACES = ("interop", "interop.eu")
    TABLES = {
        "interop": ["interop.people", "interop.orders"],
        "interop.eu": ["interop.eu.people"],
    }
    DATASET = FakeDataset

    def __init__(self, workspace, **config):
        self.workspace = workspace
        self.config = config
        self.loaded = []

    def list_datasets(self, namespace):
        return list(self.TABLES.get(namespace, []))

    def load_dataset(self, identifier):
        self.loaded.append(identifier)
        return self.DATASET(identifier)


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


def _names(listing):
    return [(entry[0], entry[1]) for entry in listing]


def _detail(listing, collection, name):
    for entry in listing:
        if (entry[0], entry[1]) == (collection, name):
            return entry[2] if len(entry) > 2 else {}
    raise AssertionError(f"{collection}.{name} was not projected")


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


def test_sync_is_owner_only(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")  # owner
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200


@pytest.mark.parametrize("identity", ["wren", "stranger"])
def test_sync_as_outsider_is_404(db, binding_lib, stub_lib, metastore, as_identity, identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity(identity)
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 404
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
    assert _names(stub_lib.calls[0][1]) == EXPECTED_LISTING


def test_sync_uses_list_collections_when_the_library_has_it(
    db, binding_lib, stub_lib, metastore, as_identity
):
    metastore(FakeListingMetastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200
    assert _names(stub_lib.calls[0][1]) == EXPECTED_LISTING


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
    stub_lib.listings[WS] = [(c, n, {}) for c, n in EXPECTED_LISTING]

    _install_failing_metastore(monkeypatch, exc)
    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert response.status_code == expected
    assert "unchanged" in response.json()["detail"]
    assert stub_lib.calls == []
    assert _names(stub_lib.listings[WS]) == EXPECTED_LISTING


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
    as_identity("olive")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["listing_synced_at_ms"] == 1_700_000_000_000
    assert payload["listing_count"] == 24


def test_get_reports_never_refreshed_as_nulls(db, binding_lib, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    payload = client.get(f"/v1/workspaces/{WS}/catalog").json()
    assert payload["listing_synced_at_ms"] is None
    assert payload["listing_count"] is None


def test_get_degrades_when_the_library_predates_the_stamp(db, binding_lib, as_identity):
    _seed_workspace(db)
    record = _bind(binding_lib)
    del record.listing_synced_at_ms
    del record.listing_count
    as_identity("olive")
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

        def _probe(kind, config, auth_mode, workspace, google_account):
            seen.append(
                {
                    "kind": kind,
                    "config": config,
                    "workspace": workspace,
                    "google_account": google_account,
                }
            )
            return dict(outcome)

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


_GLUE = {
    "catalog_type": "rest",
    "uri": "https://glue.us-east-1.amazonaws.com/iceberg",
    "warehouse": "111122223333",
    "aws": {"region": "us-east-1", "access-key-id": "AKIDEXAMPLE"},
}
_SERVER = {"host": "db.example.com", "dbname": "app", "user": "reader"}


def _edit_test(binding_lib, kind, saved, edited, inject_as, **body):
    _bind(
        binding_lib,
        kind=kind,
        config=saved,
        auth_mode="stored",
        ciphertext="saved",
        kms_key=KMS_KEY,
        inject_as=inject_as,
    )
    auth = {"mode": "stored", "inject_as": inject_as}
    return client.post(
        "/v1/catalog-connections/test",
        json={"kind": kind, "config": edited, "auth": auth, "workspace": WS, **body},
    )


@pytest.mark.parametrize(
    "kind, saved, change, inject_as",
    [
        ("iceberg", _GLUE, {"warehouse": "444455556666"}, "aws.secret-access-key"),
        ("postgres", _SERVER, {"port": 5432, "dbname": "other"}, "password"),
    ],
)
def test_an_owners_edit_is_tested_with_the_saved_secret(
    db, binding_lib, kms_lib, probe_result, as_identity, caplog, kind, saved, change, inject_as
):
    _seed_workspace(db)
    _seed_account_member(db)
    as_identity("olive")
    response = _edit_test(binding_lib, kind, saved, {**saved, **change}, inject_as)
    assert response.status_code == 200, response.text
    assert kms_lib.decrypted == [("saved", KMS_KEY)]
    expected = copy.deepcopy({**saved, **change})
    route_module._inject(expected, inject_as, DECRYPTED.decode())
    assert probe_result.seen[-1]["config"] == expected
    assert DECRYPTED.decode() not in response.text + caplog.text

    # and saved with it, still encrypted as it was
    body = {
        "kind": kind,
        "config": {**saved, **change},
        "auth": {"mode": "stored", "inject_as": inject_as},
    }
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 200, response.text
    assert binding_lib.bindings[WS].ciphertext == "saved"
    assert binding_lib.bindings[WS].config == {**saved, **change}


@pytest.mark.parametrize(
    "kind, saved, change, inject_as",
    [
        ("iceberg", _GLUE, {"uri": "https://evil.example/"}, "aws.secret-access-key"),
        (
            "iceberg",
            _GLUE,
            {"aws": {"region": "us-east-1", "access-key-id": "OTHER"}},
            "aws.secret-access-key",
        ),
        (
            "iceberg",
            {"uri": "https://catalog.example/"},
            {"oauth2-server-uri": "https://evil.example/token"},
            "credential",
        ),
        ("postgres", _SERVER, {"host": "evil.example"}, "password"),
        ("postgres", _SERVER, {"port": 6543}, "password"),
        ("postgres", _SERVER, {"dsn": "postgres://evil.example/app", "host": None}, "password"),
    ],
)
def test_a_saved_secret_is_never_sent_to_another_address_or_account(
    db, binding_lib, kms_lib, probe_result, as_identity, kind, saved, change, inject_as
):
    _seed_workspace(db)
    _seed_account_member(db)
    as_identity("olive")
    response = _edit_test(binding_lib, kind, saved, {**saved, **change}, inject_as)
    assert response.status_code == 400
    assert "again" in response.json()["detail"]
    assert kms_lib.decrypted == [] and probe_result.seen == []

    body = {
        "kind": kind,
        "config": {**saved, **change},
        "auth": {"mode": "stored", "inject_as": inject_as},
    }
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 400
    assert "again" in response.json()["detail"]
    assert binding_lib.bindings[WS].config == saved


@pytest.mark.parametrize("identity", ["adam", "wren", "stranger"])
def test_only_an_owner_can_test_with_the_saved_secret(
    db, binding_lib, kms_lib, probe_result, as_identity, identity
):
    _seed_workspace(db)
    _seed_account_member(db, identity=identity)
    as_identity(identity)
    assert _edit_test(binding_lib, "postgres", _SERVER, _SERVER, "password").status_code == 404
    assert kms_lib.decrypted == [] and probe_result.seen == []


def test_a_saved_secret_is_not_delivered_to_another_setting(
    db, binding_lib, kms_lib, probe_result, as_identity
):
    _seed_workspace(db)
    _seed_account_member(db)
    as_identity("olive")
    response = _edit_test(
        binding_lib,
        "iceberg",
        {"uri": "https://catalog.example/"},
        {"uri": "https://catalog.example/"},
        "token",
        auth={"mode": "stored", "inject_as": "header.x-key"},
    )
    assert response.status_code == 400
    assert kms_lib.decrypted == [] and probe_result.seen == []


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


def test_saved_test_is_owner_only(db, binding_lib, probe_result, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 200
    # A non-owner member gets the same answer as a stranger -- 404 -- so neither
    # can use these routes to learn that the workspace exists.
    as_identity("adam")
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 404


@pytest.mark.parametrize("identity", ["wren", "stranger"])
def test_saved_test_refuses_an_outsider(db, binding_lib, probe_result, as_identity, identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity(identity)
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 404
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
    as_identity("olive")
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
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 200


# ---------------------------------------------------------------------------
# Schema and statistics collection
#
# Names alone left a stub in odata's service document but out of its
# $metadata, which emits no EntityType for a dataset with no resolvable
# columns. Collecting detail costs a table load per table and a manifest read
# on top, so the tests that matter most are the degrade paths: what a refresh
# does when one table, or every table, will not open.
# ---------------------------------------------------------------------------


def test_schema_is_projected_in_the_stored_spelling(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    schema = _detail(stub_lib.calls[0][1], "interop", "people")["schema"]
    assert schema == [
        {"id": 1, "name": "user_id", "type": "BIGINT", "nullable": False},
        {"id": 2, "name": "country", "type": "VARCHAR", "nullable": True},
    ]


def test_a_table_that_will_not_open_keeps_its_name_and_its_stored_detail(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class Selective(FakePyicebergMetastore):
        def load_dataset(self, identifier):
            if identifier == "interop.orders":
                raise RuntimeError("table metadata is corrupt")
            return FakeDataset(identifier)

    metastore(Selective)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    payload = client.post(f"/v1/workspaces/{WS}/catalog/sync").json()

    listing = stub_lib.calls[0][1]
    # still listed, so it does not disappear from the dataset browser...
    assert ("interop", "orders") in _names(listing)
    # ...and retention keeps whatever an earlier, healthier run stored rather
    # than erasing a schema that is almost certainly still correct
    assert _detail(listing, "interop", "orders") == {"retain-detail": True}
    # its neighbours are unaffected
    assert "schema" in _detail(listing, "interop", "people")
    assert payload["unreadable"] == 1
    assert payload["total"] == 3


def test_a_table_with_no_projectable_schema_still_lists(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class NoSchema(FakeDataset):
        def schema(self):
            raise NotImplementedError("nested Iceberg types are out of Tier 1 scope")

    class Metastore(FakePyicebergMetastore):
        DATASET = NoSchema

    metastore(Metastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200

    detail = _detail(stub_lib.calls[0][1], "interop", "people")
    assert "schema" not in detail
    assert detail["statistics"]["row-count"] == 1193  # 1200 less 7 deleted


def test_every_table_unreadable_is_an_unreachable_catalog(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class AllBroken(FakePyicebergMetastore):
        def load_dataset(self, identifier):
            raise ConnectionError("connection reset")

    metastore(AllBroken)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    stub_lib.listings[WS] = [(c, n, {}) for c, n in EXPECTED_LISTING]

    response = client.post(f"/v1/workspaces/{WS}/catalog/sync")
    # listing every table and reading none of them is a catalog that went away
    # mid-refresh, not a catalog of unreadable tables
    assert response.status_code == 502
    assert "unchanged" in response.json()["detail"]
    assert stub_lib.calls == []
    assert _names(stub_lib.listings[WS]) == EXPECTED_LISTING


def test_an_empty_catalog_is_not_mistaken_for_an_unreachable_one(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class Empty(FakePyicebergMetastore):
        TABLES = {}

    metastore(Empty)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    payload = client.post(f"/v1/workspaces/{WS}/catalog/sync").json()
    assert payload["total"] == 0
    assert payload["unreadable"] == 0


def test_response_reports_updated_when_only_the_detail_moved(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    class Grown(FakeDataset):
        SUMMARY = {"total-records": "1300"}

    class Metastore(FakePyicebergMetastore):
        DATASET = Grown

    metastore(Metastore)
    payload = client.post(f"/v1/workspaces/{WS}/catalog/sync").json()
    # the name list did not move, so added/removed say nothing happened
    assert (payload["added"], payload["removed"]) == (0, 0)
    assert payload["updated"] == 3


def test_the_ui_fields_are_unchanged_by_the_additions(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    payload = client.post(f"/v1/workspaces/{WS}/catalog/sync").json()
    # catalog-panel.js renders exactly these, and reads nothing else
    for field in ("workspace", "added", "removed", "total", "synced_at_ms", "duration_ms"):
        assert field in payload
    assert payload["total"] == 3


# ---------------------------------------------------------------------------
# The cheap tier: what the table metadata alone answers
#
# Loading a table for its schema already fetches its metadata document, which
# carries the snapshot summary, the last-updated time, the sort order and the
# partition spec. None of these costs a manifest read, and two of them
# (last-modified, sort order) are fields odata already consumes.
# ---------------------------------------------------------------------------


def test_counts_come_from_the_snapshot_summary_not_the_manifests(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class NoScan(FakeDataset):
        def scan(self):
            raise AssertionError("the manifests must not be read for these numbers")

    class Metastore(FakePyicebergMetastore):
        DATASET = NoScan

    metastore(Metastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200

    stats = _detail(stub_lib.calls[0][1], "interop", "people")["statistics"]
    assert stats["row-count"] == 1193  # 1200 less 7 deleted
    assert stats["data-file-count"] == 2
    assert stats["total-file-size-bytes"] == 1900


def test_delete_counts_are_projected_so_the_row_count_is_readable(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    stats = _detail(stub_lib.calls[0][1], "interop", "people")["statistics"]
    # `total-records` counts rows in data files; row-level deletes are tracked
    # separately, so a reader needs both to know the count is approximate on a
    # merge-on-read table
    assert stats["position-delete-count"] == 7


def test_last_modified_is_projected(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    detail = _detail(stub_lib.calls[0][1], "interop", "people")
    # the field odata's $metadata already reads for last-modified
    assert detail["timestamp_ms"] == FakeDataset.LAST_UPDATED_MS


def test_sort_order_is_projected_with_the_column_name_resolved(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    orders = _detail(stub_lib.calls[0][1], "interop", "people")["sort_orders"]
    field = orders[0]["fields"][0]
    assert field["source-id"] == 2
    assert field["direction"] == "desc"
    # the NAME is what saves odata a schema-document read it could not satisfy
    # for a stub anyway - resolved here, from a schema already in hand
    assert field["name"] == "country"


def test_an_unsorted_table_claims_no_sort_order(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class Unsorted(FakeDataset):
        SORT_FIELDS = ()

    class Metastore(FakePyicebergMetastore):
        DATASET = Unsorted

    metastore(Metastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")
    # Iceberg gives an unsorted table an empty sort order; projecting it would
    # make odata report `ordered: true` for a table with no order at all
    assert "sort_orders" not in _detail(stub_lib.calls[0][1], "interop", "people")


def test_partition_columns_are_projected(db, binding_lib, stub_lib, metastore, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")
    detail = _detail(stub_lib.calls[0][1], "interop", "people")
    assert detail["partition_columns"] == ["country"]


def test_a_tables_comment_is_projected(
    db, binding_lib, stub_lib, metastore, as_identity, monkeypatch
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert "description" not in _detail(stub_lib.calls[0][1], "interop", "people")

    plain = FakeDataset.metadata.fget
    described = property(
        lambda dataset: types.SimpleNamespace(**vars(plain(dataset)), description="People")
    )
    monkeypatch.setattr(FakeDataset, "metadata", described)
    client.post(f"/v1/workspaces/{WS}/catalog/sync")
    assert _detail(stub_lib.calls[1][1], "interop", "people")["description"] == "People"




def test_statistics_come_from_the_snapshot_summary(
    db, binding_lib, stub_lib, metastore, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    client.post(f"/v1/workspaces/{WS}/catalog/sync")

    stats = _detail(stub_lib.calls[0][1], "interop", "people")["statistics"]
    assert stats["row-count"] == 1193  # 1200 less 7 deleted
    assert stats["data-file-count"] == 2
    assert stats["total-file-size-bytes"] == 1900
    # no per-column bounds: they live in the manifests, which the base fake's
    # scan() refuses to serve precisely so this stays true
    assert "columns" not in stats


def test_a_table_with_no_snapshot_still_projects_its_schema(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class NeverWritten(FakeDataset):
        SUMMARY = {}

        def snapshot(self):
            return None

    class Metastore(FakePyicebergMetastore):
        DATASET = NeverWritten

    metastore(Metastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200

    detail = _detail(stub_lib.calls[0][1], "interop", "people")
    # a table nobody has written to has no counts to report - and inventing a
    # zero would be a different claim from "we do not know"
    assert "statistics" not in detail
    assert "schema" in detail
    # the metadata document still answers the structural questions
    assert detail["sort_orders"]
    assert detail["timestamp_ms"] == FakeDataset.LAST_UPDATED_MS


def test_a_catalog_with_no_metadata_document_still_projects(
    db, binding_lib, stub_lib, metastore, as_identity
):
    class Bare(FakeDataset):
        @property
        def metadata(self):
            raise AttributeError("this catalog exposes no table metadata")

        def snapshot(self):
            return None

    class Metastore(FakePyicebergMetastore):
        DATASET = Bare

    metastore(Metastore)
    _seed_workspace(db)
    _bind(binding_lib)
    as_identity("olive")
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200

    detail = _detail(stub_lib.calls[0][1], "interop", "people")
    # every cheap-tier field is independently optional; the schema is
    # unaffected by their absence, and the table still lists
    assert "timestamp_ms" not in detail
    assert "sort_orders" not in detail
    assert "statistics" not in detail
    assert "schema" in detail


def test_no_config_value_reaches_a_log_line(
    db, binding_lib, stub_lib, metastore, as_identity, caplog
):
    class Broken(FakePyicebergMetastore):
        def load_dataset(self, identifier):
            if identifier == "interop.orders":
                raise RuntimeError("catalog said: warehouse SENTINEL-WAREHOUSE is invalid")
            return FakeDataset(identifier)

    metastore(Broken)
    _seed_workspace(db)
    _bind(binding_lib, config={"uri": "https://example", "warehouse": "SENTINEL-WAREHOUSE"})
    as_identity("olive")
    with caplog.at_level(logging.DEBUG):
        assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200
    # the degrade paths log an exception TYPE and nothing else - a catalog's
    # own error text can echo configuration straight back
    assert "SENTINEL-WAREHOUSE" not in caplog.text
    assert "catalog sync: dataset could not be opened (RuntimeError)" in caplog.text


# ---------------------------------------------------------------------------
# Kind dispatch. `KNOWN_CATALOG_KINDS` is derived from the UI descriptor, so
# every offered kind is in it - and both call sites below build an ICEBERG
# metastore. These assert that a postgres binding never reaches one.
# ---------------------------------------------------------------------------


class _Binding:
    def __init__(self, kind, config=None, auth_mode="ambient"):
        self.kind = kind
        self.config = dict(config or {})
        self.auth_mode = auth_mode
        self.ciphertext = None
        self.kms_key = None
        self.inject_as = None


def test_metastore_for_refuses_postgres_instead_of_building_an_iceberg_one(monkeypatch):
    """A PostgreSQL-backed workspace has no dataset list to refresh; its tables
    are read live from the server. Refused with a 409, and - the point of the
    test - the Iceberg class is never constructed."""
    def _never(*args, **kwargs):
        raise AssertionError("postgres config reached the Iceberg metastore")

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", _never)

    from fastapi import HTTPException

    binding = _Binding("postgres", {"host": "db.example.com", "dbname": "app"})
    with pytest.raises(HTTPException) as caught:
        route_module._metastore_for(binding, "ws")
    assert caught.value.status_code == 501
    assert "no metastore handle" in caught.value.detail


def test_probe_binding_routes_postgres_away_from_iceberg(monkeypatch):
    def _never(*args, **kwargs):
        raise AssertionError("postgres config reached the Iceberg metastore")

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", _never)
    monkeypatch.setattr(
        route_module, "_probe_postgres", lambda config: {"ok": True, "marker": "pg"}
    )

    result = route_module._probe_binding(
        "postgres", {"host": "db.example.com"}, "stored", "ws", None
    )
    assert result["marker"] == "pg"


def test_probe_binding_still_rejects_a_kind_that_is_not_offered():
    result = route_module._probe_binding("mysql", {}, "stored", "ws", None)
    assert result == {
        "ok": False,
        "error_code": "unsupported",
        "upstream_status": None,
        "latency_ms": 0,
        "conclusive": True,
    }


def test_postgres_probe_reports_unsupported_without_the_core_client(monkeypatch):
    """A deployment whose opteryx-core predates the PostgreSQL connector says so,
    rather than raising - the same answer `_has_postgres` gives the capability
    descriptor."""
    monkeypatch.setattr(route_module, "_pg_client", lambda: None)
    result = route_module._probe_postgres({"host": "db.example.com", "dbname": "app"})
    assert result["error_code"] == "unsupported"
    assert result["conclusive"] is True


def test_postgres_probe_refuses_a_private_address(monkeypatch):
    """The SSRF pre-flight an Iceberg catalog gets from `assert_safe_uri`, for an
    address that is a host and a port rather than a URL. It must run BEFORE any
    connection is opened - so the client below asserts if it is ever reached."""
    def _never(*args, **kwargs):
        raise AssertionError("connected to a private address")

    monkeypatch.setattr(route_module, "_pg_client", lambda: _never)
    result = route_module._probe_postgres(
        {"host": "127.0.0.1", "port": 5432, "dbname": "app", "user": "u", "password": "p"}
    )
    assert result["ok"] is False
    assert result["error_code"] == "blocked_host"


def test_postgres_probe_lists_schemas_and_is_conclusive(monkeypatch):
    """A pass here is a pass at query time: the probe connects with the very
    credential the engine will use, unlike an ambient Iceberg probe."""
    seen = {"sql": []}

    def _rows(connection, sql, params):
        seen["connection"] = connection
        seen["sql"].append(sql)
        if "version()" in sql:
            return [["CockroachDB CCL v23.1.11 (x86_64-pc-linux-gnu)"]]
        return [["public"], ["app"]]

    monkeypatch.setattr(route_module, "_pg_client", lambda: _rows)
    # The address check has its own test above; stubbed here so this one does not
    # depend on DNS resolving a documentation hostname.
    monkeypatch.setattr(route_module, "assert_safe_host", lambda *a, **k: None)
    result = route_module._probe_postgres(
        {
            "host": "db.example.com",
            "port": 5432,
            "dbname": "app",
            "user": "reader",
            "password": "s3cret",
            "sslmode": "require",
        }
    )
    assert result["ok"] is True
    assert result["conclusive"] is True
    assert seen["connection"]["user"] == "reader"
    assert seen["connection"]["sslmode"] == "require"
    assert any("pg_namespace" in sql for sql in seen["sql"])

    # The listing is what the test came to do, and it goes FIRST: `version()`
    # must never be the query that reports a bad password.
    assert "pg_namespace" in seen["sql"][0]
    # A postgres binding says which connector; only this says what answered.
    assert result["server_flavour"] == "cockroachdb"
    assert result["server_label"] == "CockroachDB"


def test_a_probe_survives_a_server_that_will_not_answer_version(monkeypatch):
    """The flavour is a side question asked alongside the test. A server that
    refuses it has still answered everything the test came for, so the test
    passes and the flavour falls back to plain PostgreSQL."""

    def _rows(connection, sql, params):
        if "version()" in sql:
            raise RuntimeError("function version() does not exist")
        return [["public"]]

    monkeypatch.setattr(route_module, "_pg_client", lambda: _rows)
    monkeypatch.setattr(route_module, "assert_safe_host", lambda *a, **k: None)
    result = route_module._probe_postgres({"host": "db.example.com", "dbname": "app"})
    assert result["ok"] is True
    assert result["server_flavour"] == "postgresql"


def test_a_failed_probe_reports_no_server_identity(monkeypatch):
    """Nothing was established, so nothing is claimed - and nothing is recorded
    against the workspace either."""

    def _rows(connection, sql, params):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(route_module, "_pg_client", lambda: _rows)
    monkeypatch.setattr(route_module, "assert_safe_host", lambda *a, **k: None)
    result = route_module._probe_postgres({"host": "db.example.com", "dbname": "app"})
    assert result["ok"] is False
    assert "server_flavour" not in result


def test_auth_mode_must_be_one_the_kind_offers():
    """AUTH_MODES lists every mode that exists; AUTH_MODES_BY_KIND lists what
    each kind OFFERS. Postgres has no ambient form (it authenticates with a
    password), so an ambient postgres binding is refused here - not written
    without a credential to fail in the worker at the first query."""
    from fastapi import HTTPException

    from app.routes.v1.catalog_kinds import AUTH_MODES_BY_KIND

    assert AUTH_MODES_BY_KIND["iceberg"] == ("ambient", "stored")
    assert AUTH_MODES_BY_KIND["postgres"] == ("stored",)

    body = route_module.CatalogBindingRequest(
        kind="postgres",
        config={"host": "db.example.com", "dbname": "app", "user": "reader"},
        auth=route_module.CatalogAuthRequest(mode="ambient"),
    )
    with pytest.raises(HTTPException) as caught:
        route_module.validate_and_write_binding("ws", body, "justin")
    assert caught.value.status_code == 400
    assert "does not support auth mode 'ambient'" in caught.value.detail


# ---------------------------------------------------------------------------
# PostgreSQL dataset-list projection: the sync route's counterpart of
# `_external_projection`, binding each table through the engine's own connector.
# ---------------------------------------------------------------------------


def _read_back(manifest, relation):
    """`manifest` as `PostgresConnector._read_stats_manifest` sees it: written,
    then decoded by position with ordinal bounds - so a test asserts what the
    engine will read, not what the builder was told."""
    from opteryx.compiled.planner.native_manifest import decode_manifest_parquet

    return decode_manifest_parquet(
        manifest.to_parquet(),
        tuple(column.name for column in relation.columns),
        tuple(column.column_type.physical for column in relation.columns),
        {},
        True,
        False,
    )


class _FakeLogical:
    def __init__(self, kind, precision=None, scale=None):
        self.kind = types.SimpleNamespace(name=kind)
        self.precision = precision
        self.scale = scale


class _FakeColumnType:
    def __init__(self, spelling, logical=None):
        self._spelling = spelling
        self.logical = logical

    def __str__(self):
        return self._spelling


class _FakeRelation:
    def __init__(self, columns, row_count_estimate=None, name="t"):
        self.name = name
        self.columns = [
            types.SimpleNamespace(name=name, column_type=column_type) for name, column_type in columns
        ]
        self.row_count_estimate = row_count_estimate


# The server OID each display spelling these tests use stands for (pg_type).
_FAKE_OIDS = {"INT32": 23, "INT64": 20, "VARCHAR": 25, "DECIMAL(6, 1)": 1700, "TIMESTAMP[us]": 1114}


class _FakeTable:
    def __init__(self, relation=None, error=None):
        self._relation = relation
        self._error = error

    def get_dataset_schema(self):
        if self._error is not None:
            raise self._error
        return self._relation

    def column_oid(self, column):
        return _FAKE_OIDS[str(column.column_type)]


class _FakeGateway:
    """Attribute-shaped like opteryx.connectors.postgres_connector.PostgresConnector."""

    tables = {}
    constructed = []

    def __init__(self, **config):
        type(self).constructed.append(config)
        self.connection_config = {k: v for k, v in config.items() if k != "preserve_sql_case"}

    def table_engine(self, name, telemetry=None):
        return type(self).tables[name]


def _postgres_fixture(monkeypatch, listing_rows, tables, nullability_rows=(), size_rows=(),
                      stats_rows=(), written=None, reltuples_rows=(), exact_counts=None,
                      analyzed=None, key_rows=(), clustered_rows=(), partition_rows=(),
                      index_rows=()):
    """The projection asks three whole-database questions: the table list, the
    column nullability, and the table sizes. The double answers each by the
    relation it names, so a test states only the rows it cares about."""
    _FakeGateway.tables = tables
    _FakeGateway.constructed = []
    if written is None:
        written = []
    if exact_counts is None:
        exact_counts = {}
    if analyzed is None:
        analyzed = []

    def _rows(config, sql, params):
        if "information_schema.tables" in sql:
            return listing_rows
        if "information_schema.columns" in sql:
            return [list(row) for row in nullability_rows]
        if "information_schema.table_constraints" in sql:
            return [list(row) for row in key_rows]
        if "pg_catalog.pg_index" in sql:
            return [list(row) for row in clustered_rows]
        if "pg_catalog.pg_partitioned_table" in sql:
            return [list(row) for row in partition_rows]
        if "information_schema.statistics" in sql:
            return [list(row) for row in index_rows]
        if "pg_total_relation_size" in sql:
            return [list(row) for row in size_rows]
        if "pg_catalog.pg_stats" in sql:
            return [list(row) for row in stats_rows]
        if "c.reltuples" in sql:
            return [list(row) for row in reltuples_rows]
        if sql.startswith("SELECT count(*)"):
            return [[str(exact_counts.get(sql, 0))]]
        if sql.startswith("ANALYZE "):
            analyzed.append(sql)
            return []
        raise AssertionError(f"unexpected projection query: {sql}")

    monkeypatch.setattr(route_module, "_pg_connector_class", lambda: _FakeGateway)
    monkeypatch.setattr(route_module, "_pg_client", lambda: _rows)
    monkeypatch.setattr(route_module, "assert_safe_host", lambda *a, **k: None)
    monkeypatch.setattr(route_module, "_binding_config", lambda binding: dict(binding.config, password="pw"))
    # The metadata store is the workspace's own; `written` records what a refresh
    # would have put in it so a test can assert the manifest without any storage.
    monkeypatch.setattr(route_module, "_workspace_metadata_store", lambda ws: (None, "the-bucket"))
    monkeypatch.setattr(
        route_module,
        "_write_postgres_stats_manifest",
        lambda store, ws, schema, table, relation, row_count, size, stats: written.append(
            (ws, schema, table, row_count, stats)
        ),
    )


def test_postgres_projection_lists_schema_dot_table_with_columns_and_row_count(monkeypatch):
    relation = _FakeRelation(
        [
            ("id", _FakeColumnType("INT32")),
            ("mass", _FakeColumnType("DECIMAL(6, 1)", _FakeLogical("DECIMAL", 6, 1))),
            ("seen", _FakeColumnType("TIMESTAMP[us]", _FakeLogical("TIMESTAMP"))),
        ],
        row_count_estimate=9,
    )
    _postgres_fixture(
        monkeypatch,
        [["public", "planets", "BASE TABLE"], ["pg_toast", "pg_toast_1", "BASE TABLE"]],
        {"public.planets": _FakeTable(relation)},
        nullability_rows=[
            ["public", "planets", "id", "NO"],
            ["public", "planets", "mass", "YES"],
        ],
        size_rows=[["public", "planets", "40960"]],
    )
    binding = _Binding("postgres", {"host": "db.example.com", "dbname": "app", "user": "r"}, "stored")
    binding.preserve_sql_case = False

    entries, notes = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    # pg_toast is server internals, never listed
    assert notes["listed"] == 1 and notes["unreadable"] == 0
    # This table has no `pg_stats` rows, which is the state a never-ANALYZEd
    # source is in - reported so the caller can act on it rather than wondering
    # why a successful refresh produced no statistics.
    assert notes["unanalyzed"] == 1
    assert notes["analyzed"] == 0  # not requested
    assert len(entries) == 1
    collection, name, detail = entries[0]
    assert (collection, name) == ("public", "planets")
    assert detail["statistics"] == {"row-count": 9, "total-file-size-bytes": 40960}
    # NOT NULL is reported as such; a column absent from the lookup stays
    # nullable rather than inventing a constraint.
    assert detail["schema"][0]["nullable"] is False
    assert detail["schema"][1]["nullable"] is True
    assert detail["schema"][2]["nullable"] is True
    assert [c["name"] for c in detail["schema"]] == ["id", "mass", "seen"]
    assert detail["schema"][0] == {
        "id": 1,
        "name": "id",
        "type": "INT32",
        "nullable": False,
        "remote-type": 23,
    }
    # the server's own type travels with each column, so the engine can pick the
    # wire decoder without asking the server
    assert [c["remote-type"] for c in detail["schema"]] == [23, 1700, 1114]
    assert detail["schema"][1]["type"] == "DECIMAL(6, 1)"
    assert detail["schema"][1]["precision"] == 6 and detail["schema"][1]["scale"] == 1
    assert "precision" not in detail["schema"][2]
    # the credential reached the connector, and the binding's case rule went with it
    assert _FakeGateway.constructed[0]["password"] == "pw"
    assert _FakeGateway.constructed[0]["preserve_sql_case"] is False


def test_postgres_projection_names_a_table_the_engine_cannot_bind(monkeypatch):
    """A column type the engine refuses (interval, arrays, an undeclared
    numeric) is exactly the table the listing must not promise in full: named
    with RETAIN_DETAIL and counted, the same degradation Iceberg gets."""
    _postgres_fixture(
        monkeypatch,
        [["public", "ok", "BASE TABLE"], ["public", "weird", "BASE TABLE"]],
        {
            "public.ok": _FakeTable(_FakeRelation([("a", _FakeColumnType("INT64"))])),
            "public.weird": _FakeTable(error=ValueError("column 'gap' is interval")),
        },
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, notes = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert notes["listed"] == 2 and notes["unreadable"] == 1
    assert entries[1] == ("public", "weird", {"retain-detail": True})
    assert "statistics" not in entries[0][2]  # no estimate -> no block, never a zero


def test_postgres_projection_checks_the_host_before_connecting(monkeypatch):
    seen = {}
    monkeypatch.setattr(route_module, "_pg_connector_class", lambda: _FakeGateway)
    monkeypatch.setattr(route_module, "_pg_client", lambda: lambda *a: (_ for _ in ()).throw(AssertionError("connected")))
    monkeypatch.setattr(route_module, "_binding_config", lambda binding: dict(binding.config))

    def _refuse(host, message=None):
        seen["host"] = host
        raise route_module.HTTPException(status_code=400, detail="blocked")

    monkeypatch.setattr(route_module, "assert_safe_host", _refuse)
    binding = _Binding("postgres", {"host": "10.0.0.5", "dbname": "app"})
    with pytest.raises(route_module.HTTPException):
        route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert seen["host"] == "10.0.0.5"


def test_postgres_projection_needs_the_core_connector(monkeypatch):
    from fastapi import HTTPException

    def _missing():
        raise HTTPException(status_code=501, detail="needs an opteryx-core release")

    monkeypatch.setattr(route_module, "_pg_connector_class", _missing)
    with pytest.raises(HTTPException) as caught:
        route_module._postgres_projection(_Binding("postgres", {"host": "h"}), FakeStubLib(), "ws")
    assert caught.value.status_code == 501


def test_postgres_projection_leaves_a_column_nullable_when_the_lookup_is_silent(monkeypatch):
    """A column the catalog query did not answer for - it failed, or the table
    gained a column between the two queries - stays nullable. The permissive
    direction: a lost optimisation, never an invented NOT NULL."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64")), ("b", _FakeColumnType("INT64"))])
    _postgres_fixture(
        monkeypatch,
        [["public", "t", "BASE TABLE"]],
        {"public.t": _FakeTable(relation)},
        nullability_rows=[["public", "t", "a", "NO"]],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    columns = {c["name"]: c["nullable"] for c in entries[0][2]["schema"]}
    assert columns == {"a": False, "b": True}


def test_postgres_projection_omits_a_size_a_view_has_no_answer_for(monkeypatch):
    """A view has no storage of its own and is absent from the size query by
    relkind. No `total-file-size-bytes` rather than a zero, which would read as
    an empty table instead of as not-applicable."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64"))], row_count_estimate=5)
    _postgres_fixture(
        monkeypatch,
        [["public", "a_view", "VIEW"]],
        {"public.a_view": _FakeTable(relation)},
        size_rows=[["public", "some_table", "8192"]],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert entries[0][2]["statistics"] == {"row-count": 5}


def test_postgres_projection_writes_a_stats_manifest_per_relation(monkeypatch):
    """`pg_stats` reaches the planner as a HINT manifest, one file per relation,
    rewritten by each refresh. The listing and the manifest are built from the
    same pass, so they cannot disagree about which tables exist."""
    written = []
    relation = _FakeRelation(
        [("id", _FakeColumnType("INT64")), ("name", _FakeColumnType("VARCHAR"))],
        row_count_estimate=1000,
        name="planets",
    )
    _postgres_fixture(
        monkeypatch,
        [["public", "planets", "BASE TABLE"]],
        {"public.planets": _FakeTable(relation)},
        size_rows=[["public", "planets", "40960"]],
        stats_rows=[
            ["public", "planets", "id", "0.0", "-1", "8", "1", "9", "1.0"],
            ["public", "planets", "name", "0.25", "12", "10", "Earth", "Venus", "0.1"],
        ],
        reltuples_rows=[["public", "planets", "1000"]],
        written=written,
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    route_module._postgres_projection(binding, FakeStubLib(), "aiven")

    assert len(written) == 1
    workspace, schema_name, table_name, row_count, stats = written[0]
    assert (workspace, schema_name, table_name) == ("aiven", "public", "planets")
    assert row_count == 1000
    assert set(stats) == {"id", "name"}
    assert stats["id"].null_frac == 0.0 and stats["id"].n_distinct == -1.0
    assert stats["id"].avg_width == 8
    assert (stats["id"].low, stats["id"].high) == ("1", "9")


def test_postgres_stats_entry_reads_the_n_distinct_convention():
    """PostgreSQL states `n_distinct` as a COUNT when positive and as a RATIO of
    the row count when negative (-1 being "distinct in every row", its way of
    describing a key without knowing the table's size). Both are ANALYZE
    estimates, so both are stored as not exact."""
    from opteryx.types import logical_type as lt

    # real ColumnTypes: the builder needs each column's physical type
    relation = _FakeRelation([("id", lt.INT64), ("kind", lt.VARCHAR)], name="t")
    CS = route_module._ColumnStats
    manifest = route_module._postgres_stats_manifest(
        relation,
        1000,
        40960,
        {
            "id": CS(null_frac=0.0, n_distinct=-1.0, avg_width=8, low="1", high="1000"),
            "kind": CS(null_frac=0.5, n_distinct=4.0, avg_width=6, low="a", high="z"),
        },
    )
    read = _read_back(manifest, relation)
    # A relation, not a file - the scheme says so wherever a manifest is rendered.
    assert read.file_paths() == ["postgres://t"]
    assert read.file_formats() == ["POSTGRES"]
    assert read.record_counts() == [1000]
    assert read.file_sizes() == [40960]
    # POSITIONAL and ZERO-BASED, which is how the reader keys a manifest with no
    # field ids. A 1-based key would attach every statistic to the next column.
    assert [read.total_null_count(p) for p in (0, 1)] == [0, 500]
    assert [read.column_uncompressed_sizes(p) for p in (0, 1)] == [[8000], [6000]]
    # an integer ordinalizes to itself
    assert read.extremes(0) == (1, 1000)
    # NDV is carried and ESTIMATE-flagged: -1.0 is the ratio form and resolves
    # against the row count (1000 rows, distinct in every one), 4.0 is already a
    # count. Not exact is what keeps these out of the one accessor whose answer
    # a consumer may treat as a BOUND - they are hints for costing, nothing more.
    assert read.cell(0, 0)["distinct_count"] == (1000, False)
    assert read.cell(0, 1)["distinct_count"] == (4, False)


def test_postgres_stats_entry_is_none_without_anything_to_say():
    relation = _FakeRelation([("id", _FakeColumnType("INT64"))], name="t")
    assert route_module._postgres_stats_manifest(relation, None, None, {}) is None


def test_metadata_store_passes_the_configured_bucket_to_the_catalog(monkeypatch):
    """`OpteryxCatalog` defaults `gcs_bucket` to None and stores it verbatim, so
    a handle built without one reports NO BUCKET. That is what made a refresh
    write four stub documents and zero manifests while reporting success."""
    built = {}

    class _FakeCatalog:
        def __init__(self, workspace, **kwargs):
            built.update(kwargs)
            built["workspace"] = workspace
            self.io = "file-io"
            self.gcs_bucket = kwargs.get("gcs_bucket")

    fake = types.ModuleType("opteryx_catalog")
    fake.OpteryxCatalog = _FakeCatalog
    monkeypatch.setitem(sys.modules, "opteryx_catalog", fake)
    monkeypatch.setattr(route_module, "get_config", lambda key, default=None: "the-bucket")

    file_io, bucket = route_module._workspace_metadata_store("aiven")
    assert (file_io, bucket) == ("file-io", "the-bucket")
    assert built["gcs_bucket"] == "the-bucket"
    assert built["workspace"] == "aiven"


def test_metadata_store_refuses_a_deployment_with_no_bucket(monkeypatch):
    """Not "no statistics to store" - a deployment that cannot store a native
    workspace's data either. Reporting it as a quiet no-op is what hid this."""
    from fastapi import HTTPException

    monkeypatch.setattr(route_module, "get_config", lambda key, default=None: None)
    with pytest.raises(HTTPException) as caught:
        route_module._workspace_metadata_store("aiven")
    assert caught.value.status_code == 501
    assert "GCS_BUCKET" in caught.value.detail


def test_the_writer_treats_a_bucketless_store_as_a_broken_invariant():
    """The configuration case is refused before a store exists, so reaching the
    writer without one can only be a bug - and must not be swallowed."""
    with pytest.raises(route_module.InvalidBucketError):
        route_module._write_postgres_stats_manifest(
            ("file-io", None), "ws", "public", "t", _FakeRelation([], name="t"), 1, 1, {}
        )


def test_postgres_projection_counts_a_relation_the_planner_has_no_estimate_for(monkeypatch):
    """`reltuples` is -1 for a relation nobody has ANALYZEd or VACUUMed, which is
    NOT "empty" - this workspace had two tables holding rows reporting -1.
    Reading that as unknown left them with no manifest at all."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64"))], name="iceberg_tables")
    written = []
    _postgres_fixture(
        monkeypatch,
        [["public", "iceberg_tables", "BASE TABLE"]],
        {"public.iceberg_tables": _FakeTable(relation)},
        reltuples_rows=[["public", "iceberg_tables", "-1"]],
        exact_counts={'SELECT count(*)::text FROM (SELECT 1 FROM "public"."iceberg_tables" LIMIT 100001) s': 2},
        written=written,
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert entries[0][2]["statistics"]["row-count"] == 2
    # and it now gets a manifest, where before it got none
    assert written and written[0][3] == 2


def test_postgres_projection_runs_analyze_only_when_asked(monkeypatch):
    """The one statement this service issues against a customer's database that
    is not a read. Never implicit."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64"))], name="t")
    analyzed = []
    _postgres_fixture(
        monkeypatch,
        [["public", "t", "BASE TABLE"]],
        {"public.t": _FakeTable(relation)},
        analyzed=analyzed,
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert analyzed == [], "a refresh that did not ask must stay read-only"

    _, notes = route_module._postgres_projection(binding, FakeStubLib(), "ws", analyze=True)
    assert analyzed == ['ANALYZE "public"."t"']
    assert notes["analyzed"] == 1


def test_the_manifest_path_is_recorded_on_the_projected_document(monkeypatch):
    """A manifest nothing can locate is one only the engine's own connector can
    read. Recording the path as `manifest_list` is what lets
    `Dataset.describe` find it - and through it OData's `Custom.Statistics.*`
    annotations and the Studio."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64"))], row_count_estimate=5, name="t")
    _postgres_fixture(monkeypatch, [["public", "t", "BASE TABLE"]], {"public.t": _FakeTable(relation)})
    monkeypatch.setattr(
        route_module,
        "_write_postgres_stats_manifest",
        lambda *a: "gs://bucket/ws/public/t/metadata/manifest-t.parquet",
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert entries[0][2]["manifest_list"] == "gs://bucket/ws/public/t/metadata/manifest-t.parquet"


def test_no_manifest_written_means_no_pointer_recorded(monkeypatch):
    """A pointer to a file that was never written is worse than no pointer:
    `describe` would resolve it and fail on the read."""
    relation = _FakeRelation([("a", _FakeColumnType("INT64"))], name="t")
    _postgres_fixture(monkeypatch, [["public", "t", "BASE TABLE"]], {"public.t": _FakeTable(relation)})
    monkeypatch.setattr(route_module, "_write_postgres_stats_manifest", lambda *a: None)
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
    assert "manifest_list" not in entries[0][2]


def test_bounds_are_ordinals_because_one_array_holds_every_column():
    """`min_values`/`max_values` is ONE draken ARRAY spanning every column of the
    relation, and an ARRAY carries one child type - so a table's real bounds (an
    int, a float, a str) cannot go in it. `ColumnType.ordinalize` maps them all
    onto monotonic int64, which is what ANALYZE writes and `prune_files` reads."""
    from opteryx.types import logical_type as lt

    # an integer ordinalizes to itself, which is why `id` reads 1..9
    assert route_module._ordinal_bounds("1", "9", lt.INT64) == (1, 9)
    # DATE takes the BIND-NORMALISED integer - days since the epoch - not the
    # `1992-01-04` the server renders, so the text is parsed and differenced.
    # DATE is worth the special case: `get_value_range` serves it (its ordinal
    # space IS its value space, as for INTEGER), so the bound reaches the
    # estimator instead of being stored and ignored.
    assert route_module._ordinal_bounds("2024-01-01", "2024-12-31", lt.DATE) == (
        19723,
        20088,
    )
    # a date that will not parse gives up BOTH ends - a half-range is worse
    # than none, which is the rule for every coercion failure here
    assert route_module._ordinal_bounds("January 2024", "2024-12-31", lt.DATE) == (
        None,
        None,
    )
    # a type ordinalize still refuses gets no bounds at all
    assert route_module._ordinal_bounds("1", "9", lt.TIMESTAMP()) == (None, None)
    # so does a value that will not coerce
    assert route_module._ordinal_bounds("not-a-number", "9", lt.INT64) == (None, None)
    # and a missing end
    assert route_module._ordinal_bounds(None, "9", lt.INT64) == (None, None)


def test_a_column_with_no_bounds_still_holds_its_position():
    """The bound lists are positional and parallel to the schema; a gap would
    shift every later column's statistics onto the wrong column."""
    from opteryx.types import logical_type as lt

    # real ColumnTypes: `_ordinal_bounds` reads `.category`, which the display
    # double does not carry
    relation = _FakeRelation([("a", lt.INT64), ("b", lt.INT64)], name="t")
    CS = route_module._ColumnStats
    manifest = route_module._postgres_stats_manifest(
        relation,
        10,
        4096,
        {"b": CS(null_frac=0.0, n_distinct=2.0, avg_width=8, low="5", high="7")},
    )
    read = _read_back(manifest, relation)
    # 'a' had no statistics: UNKNOWN (None), not "holds no value" ((None, None)),
    # which since opteryx-core 0.10.15 would claim all ten rows are null
    assert read.extremes(0) is None
    assert read.extremes(1) == (5, 7)  # and 'b' kept its own position


def test_postgres_table_sizes_degrade_when_the_server_has_no_size_function():
    """A PostgreSQL-COMPATIBLE server need not have `pg_total_relation_size`.

    CockroachDB does not - it stores ranges, not the heap-and-TOAST layout the
    number describes - and answers with `unknown function`. The size is optional
    metadata every consumer already guards with `if size:`, so an unanswerable
    size query must cost the SIZES and nothing else; before this it raised
    straight out of `_postgres_projection` and no Cockroach workspace could
    complete a refresh at all.
    """

    class _Gateway:
        connection_config = {"host": "db.example.com"}

    def _raises(connection, sql, params):
        assert "pg_total_relation_size" in sql
        raise RuntimeError("postgres ERROR [42883]: unknown function: pg_total_relation_size()")

    assert route_module._postgres_table_sizes(_raises, _Gateway()) == {}


# ---------------------------------------------------------------------------
# Keys, clustering and partitioning. Everything else the refresh collects is an
# ANALYZE estimate that drifts; a constraint is enforced on every write, and a
# storage engine's clustering is a property of where the rows physically are.
# Both are STRUCTURE, so they land on the dataset document rather than in the
# hint manifest.
# ---------------------------------------------------------------------------


def _key_row(schema, table, constraint, kind, column, position):
    return [schema, table, constraint, kind, column, str(position)]


def test_relation_keys_group_a_composite_key_in_key_order():
    """Key ORDER is the fact worth collecting - it is the order the rows are
    stored in on an engine that clusters by the primary index - so the columns
    come back as a sequence, ordered by `ordinal_position` rather than by the
    order the rows happened to arrive in."""
    rows = [
        _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "line_no", 2),
        _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "order_id", 1),
    ]
    keys = route_module._relation_keys(
        lambda connection, sql, params: rows, _Gateway(), "$1", ["pg_catalog"]
    )

    assert keys[("public", "lines")].primary_key == ("order_id", "line_no")


def test_only_a_single_column_constraint_makes_a_column_unique():
    """A member of a COMPOSITE key is not unique on its own, and the one
    consumer of this field reads it as "distinct in every row" - so claiming it
    for `(order_id, line_no)`'s `order_id` is a wrong answer, not a weak hint.
    A single-column UNIQUE beside the composite key still counts."""
    rows = [
        _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "order_id", 1),
        _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "line_no", 2),
        _key_row("public", "lines", "lines_ref_key", "UNIQUE", "reference", 1),
    ]
    keys = route_module._relation_keys(
        lambda connection, sql, params: rows, _Gateway(), "$1", ["pg_catalog"]
    )

    assert keys[("public", "lines")].unique_columns == frozenset({"reference"})


def test_keys_are_asked_the_standard_way_so_every_flavour_answers():
    """PRIMARY KEY and UNIQUE are SQL-standard. This is the one collector with
    no flavour guard, and it must stay that way: a fork nobody has recognised
    still contributes its keys, and on a server whose `pg_stats` is closed to
    the account by column privilege these may be the only metadata collected."""
    seen = {}

    def _rows(connection, sql, params):
        seen["sql"] = sql
        return []

    route_module._relation_keys(_rows, _Gateway(), "$1", ["pg_catalog"])

    assert "information_schema.table_constraints" in seen["sql"]
    assert "information_schema.key_column_usage" in seen["sql"]
    assert "pg_catalog" not in seen["sql"].replace("$1", "")


def test_postgres_projection_marks_key_columns_on_the_schema(monkeypatch):
    """The key position, not a boolean - a composite key's order is the point -
    and `unique` only where the column stands alone. Both ABSENT rather than
    false elsewhere, so a reader can tell "not a key" from "not collected"."""
    relation = _FakeRelation(
        [
            ("order_id", _FakeColumnType("INT32")),
            ("line_no", _FakeColumnType("INT32")),
            ("reference", _FakeColumnType("VARCHAR")),
            ("note", _FakeColumnType("VARCHAR")),
        ]
    )
    _postgres_fixture(
        monkeypatch,
        [["public", "lines", "BASE TABLE"]],
        {"public.lines": _FakeTable(relation)},
        key_rows=[
            _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "order_id", 1),
            _key_row("public", "lines", "lines_pkey", "PRIMARY KEY", "line_no", 2),
            _key_row("public", "lines", "lines_ref_key", "UNIQUE", "reference", 1),
        ],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    columns = {column["name"]: column for column in entries[0][2]["schema"]}
    assert columns["order_id"]["primary-key"] == 1
    assert columns["line_no"]["primary-key"] == 2
    assert "unique" not in columns["order_id"]
    assert columns["reference"]["unique"] is True
    assert "primary-key" not in columns["reference"]
    assert "primary-key" not in columns["note"] and "unique" not in columns["note"]


def _cockroach(monkeypatch):
    from app.postgres_flavour import ServerIdentity

    monkeypatch.setattr(
        route_module,
        "read_server_identity",
        lambda *a, **k: ServerIdentity(route_module.COCKROACHDB, "CockroachDB CCL v26.2.6", "x"),
    )


def test_cockroach_primary_key_is_projected_as_the_sort_order(monkeypatch):
    """Cockroach has no heap: every row lives in the primary index, so the
    primary key IS the physical order - maintained on every write rather than
    declared once. It needs no corroboration, and a DESC key column is carried
    through because a sort order claiming ascending for one is wrong."""
    _cockroach(monkeypatch)
    relation = _FakeRelation(
        [("region", _FakeColumnType("VARCHAR")), ("seen", _FakeColumnType("INT64"))]
    )
    _postgres_fixture(
        monkeypatch,
        [["public", "events", "BASE TABLE"]],
        {"public.events": _FakeTable(relation)},
        key_rows=[
            _key_row("public", "events", "events_pkey", "PRIMARY KEY", "region", 1),
            _key_row("public", "events", "events_pkey", "PRIMARY KEY", "seen", 2),
        ],
        index_rows=[
            ["public", "events", "region", "ASC"],
            ["public", "events", "seen", "DESC"],
        ],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    assert entries[0][2]["sort_orders"] == [
        {
            "order-id": 0,
            "fields": [
                {"source-id": 1, "name": "region", "direction": "asc"},
                {"source-id": 2, "name": "seen", "direction": "desc"},
            ],
        }
    ]


def test_a_hidden_cockroach_key_column_projects_no_order_at_all(monkeypatch):
    """The two shapes Cockroach puts in front of us: a table with no declared
    primary key gets a hidden `rowid`, and a hash-sharded index prepends a
    hidden computed shard column. Neither appears in `SELECT *`, so neither is
    in the bound schema - and a table ordered by `(shard, customer)` is NOT
    ordered by `(customer)`, it is interleaved by a hash nobody can see.
    Projecting the visible remainder would be a wrong order, not a partial one.
    """
    _cockroach(monkeypatch)
    relation = _FakeRelation([("customer", _FakeColumnType("VARCHAR"))])
    _postgres_fixture(
        monkeypatch,
        [["public", "visits", "BASE TABLE"]],
        {"public.visits": _FakeTable(relation)},
        key_rows=[
            _key_row(
                "public", "visits", "visits_pkey", "PRIMARY KEY",
                "crdb_internal_customer_shard_16", 1,
            ),
            _key_row("public", "visits", "visits_pkey", "PRIMARY KEY", "customer", 2),
        ],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    assert "sort_orders" not in entries[0][2]


def test_a_clustered_postgres_table_is_only_sorted_while_the_order_holds(monkeypatch):
    """`CLUSTER` is a one-time rewrite and `indisclustered` says yes forever, so
    the declaration is checked against ANALYZE's own measurement of whether the
    heap still matches. A correlation that has decayed projects no order: a
    stale claim of sortedness is the one wrong answer this field can make."""
    relation = _FakeRelation(
        [("id", _FakeColumnType("INT32")), ("name", _FakeColumnType("VARCHAR"))]
    )

    def _project(correlation):
        _postgres_fixture(
            monkeypatch,
            [["public", "planets", "BASE TABLE"]],
            {"public.planets": _FakeTable(relation)},
            clustered_rows=[["public", "planets", "id", "0"]],
            stats_rows=[["public", "planets", "id", "0.0", "-1", "8", "1", "9", correlation]],
        )
        binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
        binding.preserve_sql_case = False
        entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")
        return entries[0][2]

    assert _project("1.0")["sort_orders"] == [
        {"order-id": 0, "fields": [{"source-id": 1, "name": "id", "direction": "asc"}]}
    ]
    assert "sort_orders" not in _project("0.4")


def test_a_clustered_table_nobody_has_analyzed_projects_no_order(monkeypatch):
    """No `pg_stats` row means no measurement, and no measurement means the
    declaration stands uncorroborated. Absent, not assumed true."""
    relation = _FakeRelation([("id", _FakeColumnType("INT32"))])
    _postgres_fixture(
        monkeypatch,
        [["public", "planets", "BASE TABLE"]],
        {"public.planets": _FakeTable(relation)},
        clustered_rows=[["public", "planets", "id", "0"]],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    assert "sort_orders" not in entries[0][2]


def test_declarative_partitioning_is_projected_as_partition_columns(monkeypatch):
    """`PARTITION BY RANGE/LIST/HASH` is the one piece of PostgreSQL structure
    that means what a partition spec means here - the rows really are separated
    by these columns' values and the server enforces it - so it is projected as
    structure rather than as another hint."""
    relation = _FakeRelation(
        [("country", _FakeColumnType("VARCHAR")), ("day", _FakeColumnType("INT64"))]
    )
    _postgres_fixture(
        monkeypatch,
        [["public", "sales", "BASE TABLE"]],
        {"public.sales": _FakeTable(relation)},
        partition_rows=[["public", "sales", "country"], ["public", "sales", "day"]],
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, _ = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    assert entries[0][2]["partition_columns"] == ["country", "day"]


def test_a_server_that_will_not_answer_about_keys_still_lists(monkeypatch):
    """Structure is an enrichment on top of a listing the customer asked for.
    A server too old for `pg_partitioned_table`, or an account without the
    privilege to read a catalog, costs the metadata and not the refresh."""
    relation = _FakeRelation([("id", _FakeColumnType("INT32"))])
    _postgres_fixture(
        monkeypatch,
        [["public", "planets", "BASE TABLE"]],
        {"public.planets": _FakeTable(relation)},
    )
    original = route_module._relation_keys
    monkeypatch.setattr(
        route_module,
        "_relation_keys",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("permission denied")),
    )
    binding = _Binding("postgres", {"host": "db.example.com"}, "stored")
    binding.preserve_sql_case = False

    entries, notes = route_module._postgres_projection(binding, FakeStubLib(), "ws")

    assert notes["listed"] == 1 and notes["unreadable"] == 0
    assert [column["name"] for column in entries[0][2]["schema"]] == ["id"]
    assert "primary-key" not in entries[0][2]["schema"][0]
    assert original is not route_module._relation_keys


def test_postgres_system_schemas_exclude_the_cockroach_internals():
    """`crdb_internal` is CockroachDB's `pg_catalog`, and excluding it is not
    cosmetic: `_postgres_row_counts` falls back to `count(*)` wherever
    `reltuples` is negative, CockroachDB reports NULL there for every relation,
    and crdb_internal carries ~90 cluster-wide virtual tables - so leaving it in
    spent a fan-out query per table counting rows nothing would ever list."""
    assert "crdb_internal" in route_module._POSTGRES_SYSTEM_SCHEMAS
    assert "pg_extension" in route_module._POSTGRES_SYSTEM_SCHEMAS
    # The placeholder string the queries build is sized off this tuple, so a
    # schema added here must not leave `$n` and the parameter list disagreeing.
    assert len(set(route_module._POSTGRES_SYSTEM_SCHEMAS)) == len(
        route_module._POSTGRES_SYSTEM_SCHEMAS
    )


class _Gateway:
    """The one attribute the statistics collectors touch."""

    connection_config = {"host": "db.example.com", "dbname": "app"}


# ---------------------------------------------------------------------------
# CockroachDB statistics. It speaks the PostgreSQL wire protocol and keeps none
# of PostgreSQL's planner catalogs, so the same facts are asked for the way it
# actually publishes them.
# ---------------------------------------------------------------------------


def test_cockroach_statistics_are_read_from_show_statistics(monkeypatch):
    """`pg_stats` reports a null FRACTION; Cockroach reports a null COUNT. The
    manifest speaks the pg_stats dialect, so the conversion happens here rather
    than in every reader.

    The row shapes below are what a live v26.2.6 cluster actually returns:
    every value as text, `column_names` as an array's text form."""
    calls = []

    def _rows(connection, sql, params):
        calls.append(sql)
        return [
            # column_names, row_count, distinct_count, null_count, avg_size,
            # histogram_id (None here - the bounds path has its own test)
            ("{id}", "1000", "1000", "0", "8", None),
            ("{name}", "1000", "37", "250", "12", None),
            # a multi-column statistic describes a COMBINATION, not a column
            ("{id,name}", "1000", "1000", "0", "20", None),
        ]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "planets")]
    )

    assert "SHOW STATISTICS FOR TABLE" in calls[0]
    assert '"public"."planets"' in calls[0]

    assert counts[("public", "planets")] == 1000
    columns = stats[("public", "planets")]
    assert set(columns) == {"id", "name"}, "a two-column statistic is not a column"
    assert columns["name"].null_frac == 0.25
    assert columns["name"].n_distinct == 37.0
    assert columns["name"].avg_width == 12
    # No histogram id on these rows, so no bounds: absent rather than faked.
    assert columns["name"].low is None


def test_cockroach_statistics_survive_a_table_that_will_not_answer(monkeypatch):
    """One relation's statistics are not the run. An un-analyzed Cockroach table
    is unknown in exactly the way an un-ANALYZEd PostgreSQL one is."""

    def _rows(connection, sql, params):
        if "refuses" in sql:
            raise RuntimeError("relation does not exist")
        return [("{id}", "5", "5", "0", "8", None)]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "refuses"), ("public", "works")]
    )
    assert ("public", "refuses") not in counts
    assert counts[("public", "works")] == 5


def test_cockroach_row_count_of_zero_does_not_divide_by_zero():
    def _rows(connection, sql, params):
        return [("{id}", "0", "0", "0", "0", None)]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "empty")]
    )
    assert counts[("public", "empty")] == 0
    assert stats[("public", "empty")]["id"].null_frac == 0.0


def test_unparseable_statistics_are_absent_rather_than_wrong():
    """These arrive as text and a server is free to answer something else.
    Absence means "not known"; a zero would mean "known to be none"."""

    def _rows(connection, sql, params):
        return [("{id}", "not-a-number", "5", "0", "8", None)]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "odd")]
    )
    assert counts == {}
    assert stats == {}


def test_a_hint_collector_that_fails_does_not_fail_the_refresh():
    """Statistics are hints. An engine that cannot answer should cost a
    less-well-costed query, not a dataset list that will not refresh."""

    def _explode():
        raise RuntimeError("pg_stats does not exist")

    assert route_module._degrade("column statistics", _explode, {}) == {}
    assert route_module._degrade("row counts", lambda: {"a": 1}, {}) == {"a": 1}


def test_the_newest_generation_of_cockroach_statistics_wins():
    """Cockroach's automatic statistics ACCUMULATE - a table carries every
    generation it has ever had. A `lineitem` loaded in stages really does
    report itself as 105k, 705k and 1.3M rows in one answer, so reading any
    row but the last would hand the planner a row count off by an order of
    magnitude. `created` is what orders them."""

    def _rows(connection, sql, params):
        return [
            ("{l_orderkey}", "105000", "26308", "0", "4", None),
            ("{l_orderkey}", "705000", "177614", "0", "4", None),
            ("{l_orderkey}", "1499579", "324370", "0", "4", None),
        ]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "lineitem")]
    )
    assert counts[("public", "lineitem")] == 1499579
    assert stats[("public", "lineitem")]["l_orderkey"].n_distinct == 324370.0


def test_cockroach_histogram_bounds_trim_the_open_ended_walls():
    """Cockroach pads a histogram over an ordered domain with an open-ended
    bucket at each end, and spells that padding differently per type:
    `-infinity`/`infinity` on a DATE, the INT32 domain extremes on an INT4.
    Reading a wall as a bound overstated l_partkey's real 1..50000 range by
    ~85,000x.

    `equal_rows` is what tells a wall from a value without knowing the type: it
    counts rows EQUAL TO the bucket's upper bound, so a wall reports zero.
    These row shapes are what the live v26.2.6 cluster returns."""

    def _rows_for(bucket_rows):
        def _rows(connection, sql, params):
            return bucket_rows

        return _rows

    # upper_bound, equal_rows
    int32_padded = [
        ("-2147483648", "0"),
        ("4", "40"),
        ("49999", "40"),
        ("2147483647", "0"),
    ]
    assert route_module._cockroach_histogram_bounds(
        _rows_for(int32_padded), _Gateway(), "1"
    ) == ("4", "49999")

    date_padded = [
        ("'-infinity'", "0"),
        ("'1992-01-04'", "40"),
        ("'1998-11-28'", "40"),
        ("'infinity'", "0"),
    ]
    # The quotes come off too: `_ordinal_bounds` would otherwise ordinalize the
    # quote character and produce a bound that is wrong rather than absent.
    assert route_module._cockroach_histogram_bounds(
        _rows_for(date_padded), _Gateway(), "1"
    ) == ("1992-01-04", "1998-11-28")

    # An UNPADDED histogram keeps both ends - trimming is driven by equal_rows,
    # never by position, so a real extreme is never mistaken for a wall.
    unpadded = [("'A'", "362755"), ("'R'", "369043")]
    assert route_module._cockroach_histogram_bounds(
        _rows_for(unpadded), _Gateway(), "1"
    ) == ("A", "R")

    # Nothing but walls says nothing about the column.
    assert route_module._cockroach_histogram_bounds(
        _rows_for([("'-infinity'", "0"), ("'infinity'", "0")]), _Gateway(), "1"
    ) == (None, None)


def test_cockroach_histogram_id_is_checked_before_it_is_interpolated():
    """SHOW HISTOGRAM takes no bind parameters, so the id is interpolated. It
    comes off the wire, so it is checked rather than trusted."""
    asked = []

    def _rows(connection, sql, params):
        asked.append(sql)
        return [("1", "1")]

    assert route_module._cockroach_histogram_bounds(
        _rows, _Gateway(), "1; DROP TABLE users"
    ) == (None, None)
    assert asked == [], "a non-numeric id is never sent"


def test_cockroach_bounds_are_fetched_only_for_the_generation_that_won():
    """Statistics ACCUMULATE, so a column carries a histogram per generation.
    Only the newest one's bounds are worth a query - the older ones describe a
    table that no longer exists."""
    asked = []

    def _rows(connection, sql, params):
        asked.append(sql)
        if "SHOW HISTOGRAM" in sql:
            return [("11", "5"), ("99", "5")]
        return [
            ("{id}", "1000", "500", "0", "8", "1001"),
            ("{id}", "2000", "900", "0", "8", "1002"),
        ]

    stats, counts = route_module._cockroach_statistics(
        _rows, _Gateway(), [("public", "t")]
    )
    assert counts[("public", "t")] == 2000
    assert (stats[("public", "t")]["id"].low, stats[("public", "t")]["id"].high) == (
        "11",
        "99",
    )
    histogram_calls = [sql for sql in asked if "SHOW HISTOGRAM" in sql]
    assert len(histogram_calls) == 1, "one query per column, not per generation"
    assert "1002" in histogram_calls[0], "the newest generation's histogram"


def test_a_view_is_never_asked_for_cockroach_statistics():
    """It answers `"x" is not a table` (42809) - a guaranteed error, one per
    view per refresh. The listing carries `table_type` so they can be left out
    rather than each costing a round trip and a log line."""
    asked = []

    def _rows(connection, sql, params):
        asked.append(sql)
        return [("{a}", "5", "5", "0", "8", None)]

    route_module._cockroach_statistics(_rows, _Gateway(), [("public", "a_table")])
    assert len(asked) == 1, "the caller passes tables only; views never reach here"


def test_firestore_projection_lists_each_collection_as_its_documents_dataset(monkeypatch):
    """Workspace = database, Firestore collection = Opteryx collection, and its
    documents are the `documents` dataset - the same spelling a query uses. A
    collection id the catalog cannot spell is left out, not written."""
    firestore_module = pytest.importorskip("opteryx.connectors.firestore_connector")
    # Ambient mode reads with this server's identity, so opteryx-core only lets
    # it at projects the deployment allows; this binding is ambient on 'p'.
    import opteryx.config

    monkeypatch.setattr(opteryx.config, "FIRESTORE_AMBIENT_PROJECTS", frozenset({"p"}))
    connector = firestore_module.FirestoreConnector
    monkeypatch.setattr(connector, "list_collection_ids", lambda self: ["clients", "jobs", "a.b"])
    monkeypatch.setattr(
        connector,
        "list_page",
        lambda self, collection, page_size, token: (
            {"documents": [{"name": "x"}]} if collection == "jobs" else {}
        ),
    )
    binding = _Binding("firestore", {"project": "p", "database": "(default)"})
    binding.preserve_sql_case = False

    entries, notes = route_module._firestore_projection(binding, FakeStubLib(), "ws")

    by_name = {(collection, name): detail for collection, name, detail in entries}
    assert set(by_name) == {("clients", "documents"), ("jobs", "documents")}
    assert [column["name"] for column in by_name[("jobs", "documents")]["schema"]] == [
        "id",
        "doc",
        "created_at",
        "updated_at",
    ]
    # `clients` listed but held no document by the time it was bound.
    assert by_name[("clients", "documents")] == {FakeStubLib.RETAIN_DETAIL: True}
    assert notes == {"listed": 2, "unreadable": 1, "unlistable": 1}


# ---------------------------------------------------------------------------
# Firestore: a house kind. Never created through these routes, but a workspace
# already bound to it is edited, tested and has its collections listed.
# ---------------------------------------------------------------------------


FIRESTORE_BODY = {
    "kind": "firestore",
    "config": {"project": "customer-project", "database": "(default)"},
    "auth": {"mode": "ambient"},
}


def test_put_firestore_edits_a_workspace_already_bound_to_it(db, binding_lib, as_identity):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "old"})
    as_identity("olive")
    body = dict(FIRESTORE_BODY, config={"project": "customer-project", "collections": ["jobs"]})
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 200, response.text
    assert binding_lib.bindings[WS].config["collections"] == ["jobs"]


@pytest.mark.parametrize("existing", [None, "iceberg"])
def test_put_firestore_cannot_bind_anything_else(db, binding_lib, as_identity, existing):
    _seed_workspace(db)
    if existing:
        _bind(binding_lib, kind=existing)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=FIRESTORE_BODY)
    assert response.status_code == 400
    assert binding_lib.write_calls == []


def test_an_edit_without_a_secret_keeps_the_saved_credential(
    db, binding_lib, kms_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    _bind(
        binding_lib,
        kind="firestore",
        config={"project": "p"},
        auth_mode="stored",
        ciphertext="saved-envelope",
        kms_key=KMS_KEY,
        inject_as="credentials",
    )
    as_identity("olive")
    body = {
        "kind": "firestore",
        "config": {"project": "p", "collections": ["jobs"]},
        "auth": {"mode": "stored", "inject_as": "credentials"},
    }
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 200, response.text
    stored = binding_lib.bindings[WS]
    assert stored.ciphertext == "saved-envelope"
    assert stored.kms_key == KMS_KEY
    assert kms_lib.encrypted == [] and kms_lib.decrypted == []


def test_a_saved_credential_is_not_redelivered_somewhere_else(
    db, binding_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib, auth_mode="stored", ciphertext="saved", kms_key=KMS_KEY, inject_as="token")
    as_identity("olive")
    body = {
        "kind": "iceberg",
        "config": {"uri": "https://example"},
        "auth": {"mode": "stored", "inject_as": "credential"},
    }
    assert client.put(f"/v1/workspaces/{WS}/catalog", json=body).status_code == 400


def test_the_open_draft_test_refuses_a_house_kind(db, probe_result, as_identity):
    """Ambient here would be control listing any project a member names."""
    _seed_account_member(db)
    as_identity("olive")
    response = client.post("/v1/catalog-connections/test", json=FIRESTORE_BODY)
    assert response.status_code == 200
    assert response.json()["error_code"] == "unsupported"
    assert probe_result.seen == []


@pytest.fixture
def firestore_probe(monkeypatch):
    seen = []

    def _probe(config, auth_mode):
        seen.append({"config": dict(config), "auth_mode": auth_mode})
        return {
            "ok": True,
            "checked": "collections_listed",
            "collections": ["clients", "jobs"],
            "collection_count": 2,
            "latency_ms": 3,
            "conclusive": auth_mode != "ambient",
        }

    monkeypatch.setattr(route_module, "_probe_firestore", _probe)
    return seen


def _collections(body):
    return client.post(f"/v1/workspaces/{WS}/catalog/collections", json=body)


def test_collections_lists_for_the_owner(db, binding_lib, firestore_probe, as_identity):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "p"})
    as_identity("olive")
    response = _collections(FIRESTORE_BODY)
    assert response.status_code == 200, response.text
    assert response.json()["collections"] == ["clients", "jobs"]
    # Ambient carries no credential at all.
    assert "credentials" not in firestore_probe[0]["config"]
    assert firestore_probe[0]["config"]["project"] == "customer-project"


@pytest.mark.parametrize("identity", ["adam", "wren", "stranger"])
def test_collections_is_owner_only(db, binding_lib, firestore_probe, as_identity, identity):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "p"})
    as_identity(identity)
    assert _collections(FIRESTORE_BODY).status_code == 404
    assert firestore_probe == []


def test_collections_needs_a_firestore_binding(db, binding_lib, firestore_probe, as_identity):
    _seed_workspace(db)
    _bind(binding_lib)  # iceberg
    as_identity("olive")
    assert _collections(FIRESTORE_BODY).status_code == 409
    assert firestore_probe == []


def test_collections_needs_a_project(db, binding_lib, firestore_probe, as_identity):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "p"})
    as_identity("olive")
    assert _collections(dict(FIRESTORE_BODY, config={})).status_code == 400


def test_collections_uses_the_saved_key_when_none_is_typed(
    db, binding_lib, firestore_probe, kms_lib, as_identity
):
    _seed_workspace(db)
    _bind(
        binding_lib,
        kind="firestore",
        config={"project": "p"},
        auth_mode="stored",
        ciphertext="saved",
        kms_key=KMS_KEY,
        inject_as="credentials",
    )
    as_identity("olive")
    body = dict(FIRESTORE_BODY, auth={"mode": "stored", "inject_as": "credentials"})
    assert _collections(body).status_code == 200
    assert kms_lib.decrypted == [("saved", KMS_KEY)]
    assert firestore_probe[0]["config"]["credentials"] == DECRYPTED.decode("utf-8")


def test_collections_uses_a_typed_key_and_never_one_from_config(
    db, binding_lib, firestore_probe, kms_lib, as_identity, caplog
):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "p"})
    as_identity("olive")
    body = {
        "kind": "firestore",
        "config": {"project": "p", "credentials": "smuggled"},
        "auth": {"mode": "stored", "secret": SECRET, "inject_as": "credentials"},
    }
    assert _collections(body).status_code == 200
    assert firestore_probe[0]["config"]["credentials"] == SECRET
    assert kms_lib.decrypted == []
    assert SECRET not in caplog.text


def test_collections_stored_with_no_key_anywhere_is_400(
    db, binding_lib, firestore_probe, as_identity
):
    _seed_workspace(db)
    _bind(binding_lib, kind="firestore", config={"project": "p"})
    as_identity("olive")
    body = dict(FIRESTORE_BODY, auth={"mode": "stored", "inject_as": "credentials"})
    assert _collections(body).status_code == 400
    assert firestore_probe == []


# --- the Firestore probe itself ---------------------------------------------


class _FakeFirestoreConnector:
    listed = ["clients", "jobs"]
    failure = None
    built = []

    def __init__(self, **kwargs):
        type(self).built.append(kwargs)

    def list_collection_ids(self):
        if type(self).failure is not None:
            raise type(self).failure
        return list(type(self).listed)


@pytest.fixture
def fake_connector(monkeypatch):
    _FakeFirestoreConnector.failure = None
    _FakeFirestoreConnector.built = []
    monkeypatch.setattr(route_module, "_firestore_connector_class", lambda: _FakeFirestoreConnector)
    return _FakeFirestoreConnector


def test_the_firestore_probe_returns_every_collection(fake_connector):
    result = route_module._probe_firestore({"project": "p"}, "ambient")
    assert result["ok"] is True
    assert result["collections"] == ["clients", "jobs"]
    assert result["collection_count"] == 2
    assert result["conclusive"] is False
    # Unfiltered: the editor is choosing the allowlist from this.
    assert "collections" not in fake_connector.built[0]
    assert fake_connector.built[0]["database"] == "(default)"


def test_a_firestore_403_is_auth_failed_not_unreachable(fake_connector):
    import urllib.error

    refusal = urllib.error.HTTPError("https://firestore", 403, "Forbidden", {}, None)
    try:
        raise RuntimeError("Firestore refused the read of project 'p'") from refusal
    except RuntimeError as wrapped:
        fake_connector.failure = wrapped
    result = route_module._probe_firestore({"project": "p"}, "ambient")
    assert result["ok"] is False
    assert result["error_code"] == "auth_failed"


def test_a_key_that_is_not_a_key_fails_without_connecting(fake_connector):
    result = route_module._probe_firestore(
        {"project": "p", "credentials": '{"type": "authorized_user"}'}, "stored"
    )
    assert result["error_code"] == "auth_failed"
    assert fake_connector.built == []


def test_the_firestore_probe_reports_unsupported_without_the_connector(monkeypatch):
    monkeypatch.setattr(route_module, "_firestore_connector_class", lambda: None)
    assert route_module._probe_firestore({"project": "p"}, "ambient")["error_code"] == "unsupported"


# --- AWS Glue and Amazon S3 Tables --------------------------------------------

AWS_CONFIG = {
    "uri": "https://glue.eu-west-2.amazonaws.com/iceberg",
    "warehouse": "111122223333",
    "aws": {"region": "eu-west-2", "access-key-id": "AKIDEXAMPLE"},
}
AWS_AUTH = {"mode": "stored", "secret": SECRET, "inject_as": "aws.secret-access-key"}
AWS_BODY = {"kind": "iceberg", "config": AWS_CONFIG, "auth": AWS_AUTH}


def test_an_aws_binding_is_stored_with_its_secret_encrypted(
    db, binding_lib, kms_lib, kms_configured, as_identity
):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=AWS_BODY)
    assert response.status_code == 200, response.text
    (written,) = binding_lib.write_calls
    assert written["config"] == AWS_CONFIG
    assert SECRET not in str(written)
    assert SECRET not in client.get(f"/v1/workspaces/{WS}/catalog").text


@pytest.mark.parametrize(
    "change",
    [
        {"uri": "https://glue.us-east-1.amazonaws.com/iceberg"},
        {"uri": "https://attacker.example/iceberg"},
        {"aws": {"region": "eu-west-2"}},
        {"aws": {**AWS_CONFIG["aws"], "role-arn": "arn:aws:iam::1:role/r"}},
    ],
)
def test_an_aws_binding_the_engine_would_refuse_is_400_and_not_stored(
    db, binding_lib, kms_lib, kms_configured, as_identity, change
):
    _seed_workspace(db)
    as_identity("olive")
    body = {**AWS_BODY, "config": {**AWS_CONFIG, **change}}
    response = client.put(f"/v1/workspaces/{WS}/catalog", json=body)
    assert response.status_code == 400, response.text
    assert binding_lib.bindings == {}


@pytest.mark.parametrize("auth", [AWS_AUTH, {"mode": "ambient"}])
def test_an_aws_secret_among_the_settings_is_refused(
    db, binding_lib, kms_lib, kms_configured, probe_result, as_identity, auth
):
    """Settings are stored unencrypted and shown to owners."""
    _seed_workspace(db)
    _seed_account_member(db)
    as_identity("olive")
    aws = {**AWS_CONFIG["aws"], "secret-access-key": SECRET}
    body = {"kind": "iceberg", "config": {**AWS_CONFIG, "aws": aws}, "auth": auth}
    for response in (
        client.put(f"/v1/workspaces/{WS}/catalog", json=body),
        client.post("/v1/catalog-connections/test", json=body),
    ):
        assert response.status_code == 400, response.text
        assert "auth.secret" in response.json()["detail"]
        assert SECRET not in response.text
    assert binding_lib.bindings == {}
    assert probe_result.seen == []


def test_opening_a_saved_aws_catalog_leaves_the_binding_without_its_secret(
    db, binding_lib, kms_lib, stub_lib, metastore, probe_result, as_identity
):
    opened = []

    class Recording(FakeListingMetastore):
        def __init__(self, workspace, **config):
            super().__init__(workspace, **config)
            opened.append(config)

    metastore(Recording)
    _seed_workspace(db)
    as_identity("olive")
    config = {**AWS_CONFIG, "aws": dict(AWS_CONFIG["aws"])}
    _bind(
        binding_lib,
        config=config,
        auth_mode="stored",
        ciphertext="envelope",
        kms_key=KMS_KEY,
        inject_as="aws.secret-access-key",
    )
    assert client.post(f"/v1/workspaces/{WS}/catalog/sync").status_code == 200
    assert client.post(f"/v1/workspaces/{WS}/catalog/test").status_code == 200
    for given in (opened[0], probe_result.seen[-1]["config"]):
        assert given["aws"]["secret-access-key"] == DECRYPTED.decode()
    assert config == AWS_CONFIG


class _Status(RuntimeError):
    def __init__(self, status):
        super().__init__("no")
        self.status = status


def _probe_files(monkeypatch, tables, auth_mode="stored", google_account=None):
    """`_probe_binding` over a catalog whose `tables` say what check_files() does, or what
    loading the table raises."""

    class Table:
        def __init__(self, outcome):
            self.outcome = outcome

        def check_files(self):
            if isinstance(self.outcome, Exception):
                raise self.outcome
            return self.outcome

    class Metastore:
        def __init__(self, workspace, **config):
            pass

        def list_collections(self):
            return ["empty", "db"]

        def list_datasets(self, namespace):
            return list(tables) if namespace == "db" else []

        def load_dataset(self, identifier):
            found = tables[identifier.removeprefix("db.")]
            if isinstance(found, _Unloadable):
                raise found
            return Table(found)

    monkeypatch.setattr(route_module, "_iceberg_metastore_class", lambda: Metastore)
    monkeypatch.setattr("app.catalog_probe.assert_safe_uri", lambda uri: None)
    return route_module._probe_binding(
        "iceberg", {"uri": "https://c.example"}, auth_mode, "draft", google_account
    )


class _Unloadable(Exception):
    status_code = 403


def _unread(status=None):
    from opteryx.exceptions import DatasetReadError

    error = DatasetReadError("Unable to read s3://lake/SENTINEL")
    error.__cause__ = _Status(status)
    return error


@pytest.mark.parametrize(
    "tables, checked",
    [
        ({}, False),
        ({"no_data": False}, False),
        ({"no_data": False, "t": True}, True),
        ({"not_iceberg": _Unloadable("no"), "t": True}, True),
        ({"not_iceberg": _Unloadable("no"), "no_data": False}, False),
    ],
)
def test_a_stored_credential_is_tested_on_a_tables_file(monkeypatch, tables, checked):
    result = _probe_files(monkeypatch, tables)
    assert result["ok"] is True
    assert result["files_checked"] is checked


@pytest.mark.parametrize(
    "outcome, code, upstream",
    [
        (_unread(403), "files_refused", 403),
        (_unread(301), "wrong_region", 301),
        (_unread(500), "internal", 500),
        (_Unloadable("no"), "auth_failed", 403),
    ],
)
def test_files_that_cannot_be_read_fail_the_test(monkeypatch, outcome, code, upstream):
    result = _probe_files(monkeypatch, {"t": outcome})
    assert (result["ok"], result["error_code"], result["upstream_status"]) == (
        False,
        code,
        upstream,
    )
    assert "SENTINEL" not in str(result)


def test_an_s3_table_with_no_credential_is_its_own_failure(monkeypatch):
    from opteryx_iceberg import NoFileCredential

    result = _probe_files(monkeypatch, {"t": NoFileCredential("SENTINEL")})
    assert result["error_code"] == "no_file_credential"


def test_a_google_catalogs_files_are_tested_as_the_workspaces_account(monkeypatch):
    account = "ws-1@accounts.iam.gserviceaccount.com"
    result = _probe_files(monkeypatch, {"t": _unread(403)}, "ambient", account)
    assert (result["error_code"], result["conclusive"]) == ("files_refused", True)
    assert _probe_files(monkeypatch, {"t": True}, "ambient", account)["files_checked"] is True



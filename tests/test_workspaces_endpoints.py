"""Tests for `app/routes/v1/workspaces.py` (create + manage-listing).

Mounts `workspaces.router` on a small, self-contained FastAPI app (same
pattern as `test_members_endpoints.py`) and fakes out Firestore with
`tests/fakes.py`'s `FakeFirestore`.

The `catalogs` Firestore database - the second store, holding each workspace's
`$properties` document - is faked by the `catalog_registry` fixture, which is
`autouse` and patches all three of the route module's entry points into it
(`build_catalog`, `read_catalog_properties`, `provision_catalog_namespace`)
plus the rollback (`release_catalog_namespace`) against one in-memory dict.
That matters more than it used to: the create route now *writes* to that
database, so an unpatched test would not merely read from whatever Firestore
project the environment points at, it would create workspaces there.

The genesis policy bootstrap (`create_genesis_policies`, formerly an HTTP call
to policy.opteryx's POL-2 endpoint) is patched out via `unittest.mock`, so
these tests exercise workspace creation without also exercising policy writes.
No real network call and no real Firestore call is made anywhere in this file.
"""

from unittest.mock import MagicMock
from unittest.mock import patch
from urllib.parse import quote

import pytest
from fastapi import FastAPI
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.workspaces import BillingIndexUnavailable
from app.auth.deps import require_bearer_token
from app.routes.v1.workspaces import router
from app.workspaces import CatalogProvisioningFailed

from tests.fakes import FakeFirestore

app = FastAPI()
app.include_router(router)

client = TestClient(app)


# ---------------------------------------------------------------------------
# Fixtures / fakes
# ---------------------------------------------------------------------------


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    # Accepts the `database=` kwarg the real client takes: most routes here
    # want this service's own `(default)` database and call it bare, but the
    # guard-properties route reaches the `catalogs` database by name. One fake
    # backs both - nothing in these tests depends on them being distinct.
    monkeypatch.setattr(
        "app.routes.v1.workspaces._get_firestore_client",
        lambda database="(default)": fake,
    )
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity, "sudo_until": 9999999999}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


class _FakePropsDoc:
    def __init__(self, data):
        self._data = data
        self.exists = True

    def to_dict(self):
        return dict(self._data)


class _FakePropsRef:
    def __init__(self, data):
        self._data = data

    def get(self):
        return _FakePropsDoc(self._data)


class _FakeCatalogRef:
    def __init__(self, props):
        self._props = props

    def document(self, doc_id):
        assert doc_id == "$properties"
        return _FakePropsRef(self._props)


class FakeCatalog:
    """Minimal double for `opteryx_catalog.OpteryxCatalog` - only the
    `$properties` surface `app/routes/v1/workspaces.py` touches (via
    `_catalog_ref`, matching `app/workspaces.py:get_workspace_properties`'s
    private-attribute reach-in). No lock/unlock or drop methods: the lock is
    set from SQL against the workspace and DROP WORKSPACE is a SQL statement
    against opteryx-core, neither is called by this service, so tests seed
    `locked-by` (or an empty props dict, for a dropped workspace) directly.
    """

    def __init__(self, workspace, props):
        self.workspace = workspace
        self._props = props

    @property
    def _catalog_ref(self):
        return _FakeCatalogRef(self._props)


def _blank_props():
    return {"deleted-at-ms": None, "deleted-by": None, "locked-by": None, "locked-at-ms": None}


@pytest.fixture(autouse=True)
def catalog_registry(monkeypatch):
    """In-memory `{workspace_name: $properties-shaped dict}` standing in for the
    whole `catalogs` Firestore database. Return value lets a test seed state
    directly (e.g. `catalog_registry["ws1"] = {"locked-by": "alice", ...}`)
    before exercising a route.

    Backs all three of this module's entry points into that database, so they
    agree with each other the way the real ones do: `build_catalog` (lock and
    soft-delete state), `read_catalog_properties` (the create path's
    reserved/claimed/deleted check) and `provision_catalog_namespace` (the
    create path's write).

    `autouse` on purpose. The create route now touches the catalog store, and a
    test that forgot this fixture would construct a real `OpteryxCatalog`
    against whatever Firestore project the environment happens to point at -
    and, since provisioning writes, would create workspaces there. Making it
    impossible to forget is cheaper than catching it in review.
    """
    registry: dict[str, dict] = {}

    def _build_catalog(name, include_deleted=False):
        # include_deleted is accepted but inert here too, matching the real
        # constructor - nothing gates on `deleted-at-ms` anymore.
        props = registry.setdefault(name, _blank_props())
        return FakeCatalog(name, props)

    def _read_catalog_properties(name):
        # No `setdefault` here, unlike `_build_catalog`: absence is the answer
        # this one exists to give (a free name), so materializing an entry
        # would destroy the distinction it is being asked about.
        props = registry.get(name)
        return dict(props) if props is not None else None

    def _provision_catalog_namespace(name, billing_account, author):
        props = registry.setdefault(name, _blank_props())
        props["billing-account-id"] = billing_account
        props["timestamp-ms"] = 1
        return dict(props)

    def _release_catalog_namespace(name):
        registry.pop(name, None)

    def _workspaces_billed_to_account(account_id, limit=None):
        # The billing index, derived from the same dict: in production it is
        # written in one batch with `billing-account-id` and cannot disagree
        # with it, so deriving it here is the honest double. A workspace whose
        # seeded properties name no account is UNBILLED and is not listed - a
        # listing test that wants a row has to say who pays for it.
        names = sorted(
            name
            for name, props in registry.items()
            if props.get("billing-account-id") == account_id and not props.get("reserved")
        )
        return names[:limit] if limit is not None else names

    monkeypatch.setattr("app.routes.v1.workspaces.build_catalog", _build_catalog)
    monkeypatch.setattr(
        "app.routes.v1.workspaces.workspaces_billed_to_account", _workspaces_billed_to_account
    )
    monkeypatch.setattr("app.routes.v1.workspaces.read_catalog_properties", _read_catalog_properties)
    monkeypatch.setattr(
        "app.routes.v1.workspaces.provision_catalog_namespace", _provision_catalog_namespace
    )
    monkeypatch.setattr(
        "app.routes.v1.workspaces.release_catalog_namespace", _release_catalog_namespace
    )

    def _stamp_template_properties(name, template, version):
        props = registry.setdefault(name, _blank_props())
        props["template"] = template
        props["template-version"] = version

    monkeypatch.setattr(
        "app.routes.v1.workspaces.stamp_template_properties", _stamp_template_properties
    )
    return registry


def _seed_account(db, account_id="acct1", name="Acme Corp"):
    db.seed(
        f"billing_accounts/{account_id}",
        {"name": name, "status": "active", "plan": "free", "payment_method": None},
    )


def _seed_member(db, account_id, identity, role="billing_admin", status_="active"):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": status_},
    )


def _seed_workspace(db, name, billing_account="acct1", members=None):
    members = members if members is not None else [{"identity": "owner1", "role": "owner"}]
    doc = {"billing_account": billing_account, "members": members, "created_at": 0}
    db.seed(f"workspaces/{name}", doc)
    return doc


GENESIS = "app.routes.v1.workspaces.create_genesis_policies"


def _genesis_raising(status_code, detail="genesis failed"):
    """A `create_genesis_policies` stub that fails the way the real one does.

    The genesis bootstrap used to be an HTTP POST to policy.opteryx, so these
    tests patched `requests.post` and handed back a fake response object
    carrying a status code. Both sides are in-process now: failure arrives as
    the `HTTPException` the route function itself raises.
    """
    return MagicMock(side_effect=HTTPException(status_code=status_code, detail=detail))


# ---------------------------------------------------------------------------
# PUT /v1/workspaces/{name} - create
# ---------------------------------------------------------------------------


def test_create_requires_billing_admin(db):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "plain-member"}

    r = client.put(
        "/v1/workspaces/ws1",
        json={"billing_account": "acct1", "members": [{"identity": "plain-member", "role": "owner"}]},
        headers={"Authorization": "Bearer t"},
    )
    app.dependency_overrides.pop(require_bearer_token, None)
    assert r.status_code == 403


def test_create_billing_account_not_found(db, as_identity):
    as_identity("admin1")
    r = client.put(
        "/v1/workspaces/ws1",
        json={"billing_account": "nope", "members": [{"identity": "admin1", "role": "owner"}]},
        headers={"Authorization": "Bearer t"},
    )
    assert r.status_code == 404


def test_create_rejects_empty_members(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    r = client.put(
        "/v1/workspaces/ws1",
        json={"billing_account": "acct1", "members": []},
        headers={"Authorization": "Bearer t"},
    )
    assert r.status_code == 400


def test_create_rejects_invalid_role(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    r = client.put(
        "/v1/workspaces/ws1",
        json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "superuser"}]},
        headers={"Authorization": "Bearer t"},
    )
    assert r.status_code == 400


def _seed_reservation(db, name):
    """A held name in the shape the *billing* database can carry: a
    `workspaces/{name}` doc marked reserved and nothing else.

    NOT what `scripts/reserve_workspace_names.py` writes, despite what this
    said before - that script seeds `catalogs/{name}/$properties`, so these
    tests were the only place this shape had ever existed and the route's check
    for it caught no real reservation. See
    `test_create_refuses_a_name_reserved_in_the_catalog` for the store that
    actually holds them. Kept because the route still honours this marker.
    """
    db._store[f"workspaces/{name}"] = {
        "reserved": True,
        "reserved_at": 1,
        "billing_account": None,
        "members": [],
    }


def test_create_rejects_reserved_names_before_calling_genesis(db, as_identity):
    """A reserved claim must not reach policy.opteryx: genesis grants land there
    before this service writes anything, and a half-created name is not cleanly
    recoverable, so the refusal has to come first."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_reservation(db, "platform")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/platform",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "reserved" in r.json()["detail"]
    mock_genesis.assert_not_called()
    assert db._store["workspaces/platform"]["reserved"] is True


def test_reservation_is_not_adoptable_by_an_identical_looking_create(db, as_identity):
    """The reserved check runs before the idempotency comparison. A reservation
    whose stored shape happens to match the request must still be refused, or the
    hold is defeated by guessing what it was seeded with."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    db._store["workspaces/platform"] = {
        "reserved": True,
        "billing_account": "acct1",
        "members": [{"identity": "admin1", "role": "owner"}],
    }
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/platform",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    mock_genesis.assert_not_called()


def test_unreserved_names_are_unaffected(db, as_identity):
    """Reservations are documents, so nothing is refused by name alone -- a name
    with no document is still first-come."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_reservation(db, "platform")
    as_identity("admin1")

    with patch(GENESIS):
        r = client.put(
            "/v1/workspaces/platformers",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 201


def test_create_rejects_names_that_are_not_lowercase(db, as_identity):
    """Firestore document IDs are case-sensitive, so `Platform` would miss the
    reservation on `platform` entirely. Rejecting the un-normalized form is what
    lets a reservation be one document rather than every case variant."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_reservation(db, "platform")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/PlatForm",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    assert "lowercase" in r.json()["detail"]
    mock_genesis.assert_not_called()


def test_reservation_is_invisible_to_the_lifecycle_routes(db, as_identity):
    """A reservation has no billing account or members, so a route that resolves
    authority from the document would be checking against nothing. It reads as
    absent instead."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_reservation(db, "platform")
    as_identity("admin1")

    headers = {"Authorization": "Bearer t"}
    assert client.get("/v1/workspaces/platform/properties", headers=headers).status_code == 404


def test_reservations_do_not_appear_in_an_accounts_workspace_listing(
    db, as_identity, catalog_registry
):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_reservation(db, "platform")
    _seed_workspace(
        db, "analytics", billing_account="acct1", members=[{"identity": "admin1", "role": "owner"}]
    )
    catalog_registry["analytics"] = {**_blank_props(), "billing-account-id": "acct1"}
    as_identity("admin1")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200
    assert [w["name"] for w in r.json()] == ["analytics"]


def test_existing_real_workspace_still_retries_idempotently(db, as_identity):
    """Only the reserved marker refuses. An ordinary workspace document must keep
    its idempotent-retry behaviour."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(
        db, "analytics", billing_account="acct1", members=[{"identity": "admin1", "role": "owner"}]
    )
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(409)):
        r = client.put(
            "/v1/workspaces/analytics",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 200


def test_create_success_writes_doc_and_calls_genesis(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={
                "billing_account": "acct1",
                "members": [{"identity": "admin1", "role": "owner"}],
            },
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 201
    body = r.json()
    assert body["name"] == "ws1"
    assert body["billing_account"] == "acct1"
    assert body["members"] == [{"identity": "admin1", "role": "owner"}]

    mock_genesis.assert_called_once()
    kwargs = mock_genesis.call_args.kwargs
    assert kwargs["workspace"] == "ws1"
    assert [(g.identity, g.role) for g in kwargs["request"].grants] == [("admin1", "owner")]
    # The caller's own claims are handed straight through, which is what keeps
    # the age gate and the audit attribution behaving as they did when the raw
    # JWT was forwarded over HTTP.
    assert kwargs["claims"]["sub"] == "admin1"

    assert db._store["workspaces/ws1"]["billing_account"] == "acct1"


@pytest.mark.parametrize(
    "catalog, maintained",
    [(None, True), ({"kind": "native"}, True), ({"kind": "iceberg", "config": {}}, False)],
)
def test_create_turns_maintenance_on_for_opteryx_storage_only(
    db, as_identity, monkeypatch, catalog, maintained
):
    """On by default, as documented. An external catalog's tables are never
    rewritten, so the platform is given no write access there."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    monkeypatch.setattr("app.routes.v1.workspaces.read_binding_kind", lambda name: None)
    monkeypatch.setattr("app.routes.v1.workspaces.validate_and_write_binding", lambda *a: 1)
    body = {"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]}
    if catalog is not None:
        body["catalog"] = catalog

    with patch(GENESIS) as mock_genesis:
        r = client.put("/v1/workspaces/ws1", json=body, headers={"Authorization": "Bearer t"})

    assert r.status_code == 201
    assert mock_genesis.call_args.kwargs["maintenance"] is maintained


# ---------------------------------------------------------------------------
# The third store: the catalog namespace
# ---------------------------------------------------------------------------


def test_create_provisions_the_catalog_namespace(db, as_identity, catalog_registry):
    """The bug this exists to close: `PUT /v1/workspaces/{name}` used to write
    only the billing document and the policy grants, so the workspace was
    authorized and billed but `opteryx_catalog` had never heard of it and every
    `CREATE TABLE` in it failed with `WorkspaceNotFound`.

    `billing-account-id` is stamped rather than left as the None the
    constructor seeds: `scripts/reserve_workspace_names.py` reads exactly that
    field to decide a name is a real workspace rather than one it may reserve.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 201
    assert catalog_registry["ws1"]["billing-account-id"] == "acct1"


def test_both_local_writes_land_before_genesis_is_called(db, as_identity, catalog_registry):
    """Ordering, asserted from inside the genesis call itself.

    The grants are the one write this service cannot take back, so both
    recoverable records have to exist before it is attempted - that is what
    makes every failure after this point a retryable one.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    observed = {}

    def _genesis(*args, **kwargs):
        observed["namespace"] = dict(catalog_registry.get("ws1") or {})
        observed["billing_doc"] = "workspaces/ws1" in db._store

    with patch(GENESIS, side_effect=_genesis):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 201
    assert observed["namespace"]["billing-account-id"] == "acct1"
    assert observed["billing_doc"] is True


def test_create_refuses_a_name_reserved_in_the_catalog(db, as_identity, catalog_registry):
    """Reservations live in `catalogs/{name}/$properties`, which is where
    `scripts/reserve_workspace_names.py` writes them - NOT in a
    `workspaces/{name}` document. The route only ever checked the latter, so
    every reserved name was claimable through this endpoint.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    catalog_registry["admin"] = {"reserved": True, "status": "reserved because ...", "reserved_at": 1}

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/admin",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "reserved" in r.json()["detail"]
    mock_genesis.assert_not_called()
    assert "workspaces/admin" not in db._store
    assert catalog_registry["admin"] == {
        "reserved": True,
        "status": "reserved because ...",
        "reserved_at": 1,
    }


@pytest.mark.parametrize("name", ["demo", "samples", "my-team", "1st_workspace"])
def test_create_refuses_a_name_genesis_could_not_grant_before_writing_anything(
    db, as_identity, catalog_registry, name
):
    """Genesis refuses a workspace opteryx-access will not issue a policy over -
    a reserved one (`demo`, `samples`, unheld here so the reservation document
    is not what stops it) or a name that is not a usable pattern segment. By
    the time genesis runs, the namespace and the billing record have landed,
    so the same refusal is asked first and leaves nothing behind.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            f"/v1/workspaces/{name}",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    mock_genesis.assert_not_called()
    assert f"workspaces/{name}" not in db._store
    assert name not in catalog_registry


@pytest.mark.parametrize(
    "name", ["victim.*", "victim.sales", "*", "a.b", "Victim", "\u212aictim", "vict\u0456m"]
)
def test_create_refuses_a_name_that_escapes_its_own_workspace(db, as_identity, catalog_registry, name):
    """SEC-06: `victim.*` became the owner pattern `victim.*.*`, filed under its
    own key, covering every dataset in `victim`. Refused before anything is
    read or written, not normalized."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            f"/v1/workspaces/{quote(name, safe='')}",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    mock_genesis.assert_not_called()
    assert f"workspaces/{name}" not in db._store
    assert name not in catalog_registry


def test_create_refuses_a_name_claimed_by_another_billing_account(db, as_identity, catalog_registry):
    """The namespace claim is what makes a name taken across accounts, and it
    is readable before anything is written, so the refusal costs no grants."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    catalog_registry["ws1"] = {**_blank_props(), "billing-account-id": "someone-else"}

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "another billing account" in r.json()["detail"]
    mock_genesis.assert_not_called()
    assert catalog_registry["ws1"]["billing-account-id"] == "someone-else"


def test_create_refuses_a_name_inside_a_soft_delete_grace_window(db, as_identity, catalog_registry):
    """A workspace whose `$properties` doc still carries `deleted-at-ms` (a
    legacy state - nothing sets this anymore; DROP WORKSPACE removes the doc
    outright) is not a free name. Provisioning over the top would silently
    resurrect whatever residual state it is still carrying."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    catalog_registry["ws1"] = {**_blank_props(), "deleted-at-ms": 1_000, "deleted-by": "someone"}

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "previous deletion" in r.json()["detail"]
    mock_genesis.assert_not_called()
    assert catalog_registry["ws1"]["deleted-at-ms"] == 1_000


def test_provisioning_failure_stops_before_genesis(db, as_identity, monkeypatch):
    """If the namespace cannot be confirmed, nothing else runs. The catalog
    write is first precisely so that its failure is the cheap one: no grants,
    no billing document, name still free.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    def _fail(name, billing_account, author):
        raise CatalogProvisioningFailed("read back billing-account-id=None")

    monkeypatch.setattr("app.routes.v1.workspaces.provision_catalog_namespace", _fail)

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 504
    mock_genesis.assert_not_called()
    assert "workspaces/ws1" not in db._store


def test_genesis_409_on_a_foreign_name_rolls_back_this_request_s_writes(
    db, as_identity, catalog_registry
):
    """A 409 with no prior claim means the name is not ours. Both writes this
    request made have to come back off, or billing.opteryx and policy.opteryx
    would each name a different owner for it.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(409)):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "workspaces/ws1" not in db._store
    assert "ws1" not in catalog_registry


def test_genesis_4xx_rolls_back_so_a_refused_caller_holds_nothing(
    db, as_identity, catalog_registry
):
    """The age gate is the common rejection. Genesis validates every grant
    before writing any, so a 4xx wrote nothing there, and the caller told "not
    yet" should not be left holding a grantless workspace on their account.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(400, detail="billing account not yet eligible")):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    assert "workspaces/ws1" not in db._store
    assert "ws1" not in catalog_registry


def test_rollback_never_removes_records_it_did_not_create(db, as_identity, catalog_registry):
    """The rollback is scoped to this request's own footprint. A retry that
    finds a pre-existing namespace and billing document, then hits a genesis
    4xx, must leave both exactly as it found them.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    _seed_workspace(db, "ws1", members=[{"identity": "admin1", "role": "owner"}])
    catalog_registry["ws1"] = {**_blank_props(), "billing-account-id": "acct1"}

    with patch(GENESIS, _genesis_raising(400, detail="billing account not yet eligible")):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    assert db._store["workspaces/ws1"]["billing_account"] == "acct1"
    assert catalog_registry["ws1"]["billing-account-id"] == "acct1"


def test_create_idempotent_retry_on_identical_body(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "admin1", "role": "owner"}])
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(409)) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={
                "billing_account": "acct1",
                "members": [{"identity": "admin1", "role": "owner"}],
            },
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 200
    assert r.json()["billing_account"] == "acct1"
    mock_genesis.assert_called_once()


def test_create_conflict_on_differing_retry(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "admin1", "role": "owner"}])
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = client.put(
            "/v1/workspaces/ws1",
            json={
                "billing_account": "acct1",
                "members": [{"identity": "someone-else", "role": "owner"}],
            },
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    mock_genesis.assert_not_called()


def test_create_conflict_when_genesis_409_with_no_existing_doc(db, as_identity):
    """The workspace already has access policies, but there's no
    `workspaces/{name}` record - a real conflict, not a retry.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(409)):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 409
    assert "workspaces/ws1" not in db._store


def test_create_leaves_both_local_records_after_a_genesis_5xx(db, as_identity, catalog_registry):
    """A 5xx out of the genesis bootstrap leaves the two local records in
    place, on purpose - this assertion is the inverse of what it used to be.

    Two things changed at once. The status is no longer rewritten: genesis was
    an HTTP call, so any 5xx from policy.opteryx became a generic 502, and
    in-process the status the bootstrap raises (504 when its own Firestore read
    fails) is the status the caller sees.

    And the records now survive it. A 5xx does not say whether the grants
    landed. A lost response to a *successful* genesis can strand a name
    permanently, and did when nothing on this side recorded the attempt.
    Keeping both records is what lets the retry recognize its own work and finish: genesis answers 409,
    and the handler reads that as success rather than as someone else's name.

    The workspace left behind is not lost - it appears in the account listing
    and can be deleted - and it is not charged for, since billing meters usage
    events and an empty workspace produces none.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(504, detail="dependent service unavailable: firestore")):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 504
    assert db._store["workspaces/ws1"]["billing_account"] == "acct1"
    assert catalog_registry["ws1"]["billing-account-id"] == "acct1"


def test_retry_after_an_uncertain_genesis_failure_completes_the_workspace(db, as_identity):
    """A stranded name, end to end: genesis commits, the caller is told
    it failed, and the retry has to finish the job rather than lose the name.

    Before the ordering change the retry saw no local record, got genesis's
    409, and returned 409 forever with no way for the customer to recover.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    body = {"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]}

    with patch(GENESIS, _genesis_raising(504, detail="dependent service unavailable: firestore")):
        first = client.put("/v1/workspaces/ws1", json=body, headers={"Authorization": "Bearer t"})
    assert first.status_code == 504

    # The grants had in fact been committed, so the retry's genesis call
    # answers 409.
    with patch(GENESIS, _genesis_raising(409)):
        retry = client.put("/v1/workspaces/ws1", json=body, headers={"Authorization": "Bearer t"})

    assert retry.status_code == 200
    assert retry.json()["billing_account"] == "acct1"


def test_retry_recovers_when_only_the_namespace_claim_survived(db, as_identity, catalog_registry):
    """The narrower strand the claim record exists for: the namespace was
    provisioned and genesis committed, but the billing document never got
    written. `existing` is None on the retry, so the old code had nothing to
    recognize; `billing-account-id` on `$properties` is that record now.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    catalog_registry["ws1"] = {**_blank_props(), "billing-account-id": "acct1"}

    with patch(GENESIS, _genesis_raising(409)):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 201
    assert db._store["workspaces/ws1"]["billing_account"] == "acct1"


def test_create_propagates_genesis_4xx_with_its_detail(db, as_identity):
    """A 4xx out of the genesis bootstrap (e.g. POL-1's age-gate check
    rejecting the caller) means *this request* isn't allowed - the real status
    and detail reach the caller rather than a generic gateway error."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS, _genesis_raising(400, detail="billing account not yet eligible")):
        r = client.put(
            "/v1/workspaces/ws1",
            json={"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]},
            headers={"Authorization": "Bearer t"},
        )

    assert r.status_code == 400
    assert r.json()["detail"] == "billing account not yet eligible"
    assert "workspaces/ws1" not in db._store


# ---------------------------------------------------------------------------
# GET /v1/accounts/{id}/workspaces - manage listing
# ---------------------------------------------------------------------------


def test_list_requires_active_account_member(db):
    _seed_account(db)
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "stranger"}
    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    app.dependency_overrides.pop(require_bearer_token, None)
    assert r.status_code == 404


def test_list_shows_active_workspace_to_any_member(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {**_blank_props(), "billing-account-id": "acct1"}
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    names = [w["name"] for w in r.json()]
    assert names == ["ws1"]


def test_list_skips_a_dropped_workspace(db, as_identity, catalog_registry):
    """DROP WORKSPACE removes the catalog's `$properties` doc outright - this
    service's own `workspaces/{name}` registration doc is untouched by it, so
    the listing has to notice the properties read came back empty and skip
    the row rather than list a workspace that no longer exists."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {}
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert r.json() == []


def test_list_504s_when_the_billing_index_cannot_be_read(
    db, as_identity, catalog_registry, monkeypatch
):
    """A 504 that names the dependency, not a 500.

    The listing is driven by a collection-group query, and that query needs an
    index it cannot create for itself; a missing or still-building one comes
    back as `FailedPrecondition`. Until this was caught it reached the browser
    as a bare 500 - indistinguishable from a bug in this service, which is how
    a missing index came to look like a broken endpoint.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    as_identity("plain-member")

    def _unavailable(account_id, limit=None):
        raise BillingIndexUnavailable("index not ready")

    monkeypatch.setattr("app.routes.v1.workspaces.workspaces_billed_to_account", _unavailable)

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 504
    assert r.json()["detail"] == "dependent service unavailable: billing index"


def test_list_does_not_report_an_unreadable_index_as_no_workspaces(
    db, as_identity, catalog_registry, monkeypatch
):
    """The failure must not read as an empty account.

    An empty listing is a legitimate answer - a new account has none - so the
    one thing this route must never do is answer 200 `[]` because it could not
    ask. A UI showing "no workspaces" for an account that has ten is the bug
    this guards.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[])
    catalog_registry["ws1"] = {"billing-account-id": "acct1"}
    as_identity("plain-member")

    def _unavailable(account_id, limit=None):
        raise BillingIndexUnavailable("index not ready")

    monkeypatch.setattr("app.routes.v1.workspaces.workspaces_billed_to_account", _unavailable)

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code != 200
    assert r.json() != []


def test_list_reports_guards_default_on_when_unset(db, as_identity, catalog_registry):
    """A workspace nobody has configured is protected on both counts.

    The catalog's guards are tri-state and resolve unset -> ON, so the
    listing must not pass the raw absence through as "off". Seeded with real
    provisioning fields (not an empty dict) so this reads as "guards never
    set on an existing workspace", not as "dropped" - see
    test_list_skips_a_dropped_workspace for the empty-dict case.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {"billing-account-id": "acct1", "timestamp-ms": 1}
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    body = r.json()[0]
    assert body["deletion_protection"] is True
    assert body["egress_protection"] is True


def test_list_reports_guards_turned_off(db, as_identity, catalog_registry):
    """Only an explicit falsey value turns a guard off - what the engine
    writes for `ALTER WORKSPACE ... SET <guard> TO OFF`."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "deletion_protection": False,
        "egress_protection": False,
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    body = r.json()[0]
    assert body["deletion_protection"] is False
    assert body["egress_protection"] is False


def test_list_reports_guards_independently_of_the_lock(db, as_identity, catalog_registry):
    """`locked-by` is NOT deletion protection, and this pins that apart.

    They are separate mechanisms on the same `$properties` doc: `locked-by`
    is the two-person asset lock, `deletion_protection` is the guard SQL
    sets. Consumers used to read the first in place of the second, which
    reported almost every workspace unprotected because almost none of them
    hold a lock. A workspace with a lock and guards left off must report the
    lock set and the guards off - neither leaking into the other.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "locked-by": "owner1",
        "locked-at-ms": 1_000,
        "deletion_protection": False,
        "egress_protection": False,
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    body = r.json()[0]
    assert body["locked_by"] == "owner1"
    assert body["deletion_protection"] is False
    assert body["egress_protection"] is False


# ---------------------------------------------------------------------------
# GET /v1/workspaces/{name}/properties - guard flags, keyed by workspace
# ---------------------------------------------------------------------------
# `_check_workspace_access` is patched rather than exercised: it queries the
# access policies with `filter=FieldFilter(...)`, which `FakeFirestore` does
# not model, and its own behaviour is covered by the access-route tests. What
# matters here is that this route consults it, honours its answer, and reads
# the guards off the catalog handle.


def test_guard_properties_requires_workspace_access(db, as_identity, catalog_registry):
    catalog_registry["ws1"] = {}
    as_identity("outsider")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=False):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    # 404 not 403 - an outsider does not learn the workspace exists.
    assert r.status_code == 404


def test_guard_properties_needs_no_billing_row(db, as_identity, catalog_registry):
    """The whole point of this route: `ws1` is seeded into the catalog only,
    with no `workspaces/{name}` doc and no billing account anywhere, and it
    still reports its guards."""
    catalog_registry["ws1"] = {"deletion_protection": False}
    as_identity("owner1")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=True):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "ws1"
    assert body["deletion_protection"] is False
    # Unset resolves to ON, same rule the listing applies.
    assert body["egress_protection"] is True


def test_guard_properties_reports_the_catalog_for_a_pre_billing_workspace(
    db, as_identity, catalog_registry
):
    """The listing cannot see a workspace with no billing row; this route can.

    A catalog marker that silently vanished for exactly those workspaces
    would repeat the bug this route was added to fix for the guards.
    """
    catalog_registry["ws1"] = {
        "catalog": {"kind": "iceberg", "auth": {"mode": "stored"}, "version": 7}
    }
    as_identity("owner1")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=True):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200
    assert r.json()["catalog"] == {
        "bound": True,
        "kind": "iceberg",
        "auth_mode": "stored",
        "version": 7,
        "listing_synced_at_ms": None,
        "listing_count": None,
        # Null until something connects: the listing reports the CONNECTOR in
        # `kind`, and only a connection can say which engine answers it.
        "server_flavour": None,
        "server_label": None,
    }


def test_guard_properties_reports_native_for_an_unbound_workspace(
    db, as_identity, catalog_registry
):
    catalog_registry["ws1"] = {}
    as_identity("owner1")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=True):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    assert r.json()["catalog"] == {"bound": False, "kind": "native"}


def test_guard_properties_defaults_both_on_when_unset(db, as_identity, catalog_registry):
    catalog_registry["ws1"] = {}
    as_identity("owner1")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=True):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200
    assert r.json()["deletion_protection"] is True
    assert r.json()["egress_protection"] is True


# ---------------------------------------------------------------------------
# There are no delete/restore endpoints. Deletion is DROP WORKSPACE, a SQL
# statement against opteryx-core (see opteryx-core's
# tests/storage/test_catalog_ddl_delegation.py), not a billing.opteryx route -
# this service has no lifecycle surface left beyond reading the two guard
# flags and `locked-by` (opteryx-catalog's two-person asset lock, taken via
# `lock_workspace(author)`; this service only reads it, covered by the
# `locked_by`/`locked_at_ms` assertions in the listing tests).
#
# `locked-by` is NOT what `ALTER WORKSPACE <name> SET deletion_protection
# TO ON|OFF` writes - that is a separate `$properties` flag, enforced inside
# the catalog and reported by the listing since the guard fields were added.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# GET /v1/accounts/{id}/workspaces - the catalog field
#
# web.opteryx's catalog-marks.js marks each workspace in the Studio's dataset
# tree and the permissions rail with the catalog backing it. It prefers this
# listing and falls back to one `GET .../catalog` per unmarked workspace,
# capped at 24, when no row carries the field. Reporting it here retires that
# fallback - and costs nothing, because the loop already reads the
# `$properties` doc it comes from.
# ---------------------------------------------------------------------------


def test_list_reports_an_unbound_workspace_as_native(db, as_identity, catalog_registry):
    """Present and explicit, never omitted: the consumer tells "this
    deployment doesn't report the field" from "this workspace is on Opteryx
    storage" by presence alone, so an unbound row must still carry it."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {"billing-account-id": "acct1", "timestamp-ms": 1}
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert r.json()[0]["catalog"] == {"bound": False, "kind": "native"}


def test_list_reports_a_bound_workspace_by_kind(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "catalog": {"kind": "iceberg", "config": {}, "version": 7},
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert r.json()[0]["catalog"] == {
        "bound": True,
        "kind": "iceberg",
        "auth_mode": "ambient",
        "version": 7,
        "listing_synced_at_ms": None,
        "listing_count": None,
        # Null until something connects: the listing reports the CONNECTOR in
        # `kind`, and only a connection can say which engine answers it.
        "server_flavour": None,
        "server_label": None,
    }


def test_list_never_carries_config_or_credentials(db, as_identity, catalog_registry):
    """The kind NAME and nothing else. `config` can name internal hosts and
    `auth` carries the ciphertext; a listing any account member can read is
    not where either belongs, and `GET .../catalog` (owner-or-admin, already
    redacting) stays the only way to read the binding."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "catalog": {
            "kind": "iceberg",
            "config": {"uri": "https://internal-host.example", "warehouse": "s3://private"},
            "auth": {
                "mode": "stored",
                "ciphertext": "SENTINEL-CIPHERTEXT",
                "kms-key": "projects/p/locations/l/keyRings/r/cryptoKeys/k",
            },
            "version": 7,
        }
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert set(r.json()[0]["catalog"]) == {
        "bound",
        "kind",
        "auth_mode",
        "version",
        "listing_synced_at_ms",
        "listing_count",
        # A product name the server volunteered about ITSELF ("cockroachdb") -
        # not config, not an address, not a credential. On a scan surface for
        # the same reason `kind` is: without it every row of a PostgreSQL-wire
        # workspace is marked PostgreSQL whatever is really answering.
        "server_flavour",
        "server_label",
    }
    assert r.json()[0]["catalog"]["auth_mode"] == "stored"  # the mode, never the material
    for leak in ("SENTINEL-CIPHERTEXT", "internal-host", "s3://private", "cryptoKeys"):
        assert leak not in r.text


def test_list_reports_a_kindless_block_as_native(db, as_identity, catalog_registry):
    """A block with no readable kind still means "not Opteryx storage" - so
    `bound` stays true and the kind degrades, rather than the row claiming
    the workspace is on Opteryx storage when it demonstrably is not."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "catalog": {"config": {}, "version": 7},
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert r.json()[0]["catalog"] == {
        "bound": True,
        "kind": "native",
        "auth_mode": "ambient",
        "version": 7,
        "listing_synced_at_ms": None,
        "listing_count": None,
        # Null until something connects: the listing reports the CONNECTOR in
        # `kind`, and only a connection can say which engine answers it.
        "server_flavour": None,
        "server_label": None,
    }


def test_list_reports_the_dataset_list_age_for_a_bound_workspace(
    db, as_identity, catalog_registry
):
    """A bound workspace with an EMPTY listing is indistinguishable from one
    with no tables, so the only honest thing a dataset browser can say is how
    old the list is - which it cannot say unless this carries it."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "billing-account-id": "acct1",
        "catalog": {
            "kind": "iceberg",
            "version": 7,
            "listing-synced-at-ms": 1_700_000_000_000,
            "listing-count": 24,
        }
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    body = r.json()[0]["catalog"]
    assert body["listing_synced_at_ms"] == 1_700_000_000_000
    assert body["listing_count"] == 24


# ---------------------------------------------------------------------------
# Templates and the billing-account age gate (`billing_eligible_at`)
# ---------------------------------------------------------------------------
#
# A brand-new billing admin may create ONE workspace from a listed template
# (Optyk's sign-up) inside the 24-hour gate: sole owner, no external catalog,
# no other workspace on the account. Everything else inside the gate is refused
# up front, before any write. The exempted workspace carries no grant hold: it
# is the caller signing up for another service, and the gate's holds don't
# apply to it.

import time as _time


@pytest.fixture
def as_gated():
    """The caller is a billing admin still inside the age gate."""
    eligible_at = int(_time.time() * 1000) + 24 * 3600 * 1000

    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {
            "sub": identity,
            "billing_eligible_at": eligible_at,
        }
        return eligible_at

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _template_body(**overrides):
    body = {
        "billing_account": "acct1",
        "members": [{"identity": "admin1", "role": "owner"}],
        "template": "optyk",
        "template_version": 1,
    }
    body.update(overrides)
    return body


def _put(name, body):
    return client.put(f"/v1/workspaces/{name}", json=body, headers={"Authorization": "Bearer t"})


def test_gated_template_create_is_let_through_without_a_grant_hold(db, as_gated, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")

    with patch(GENESIS) as mock_genesis:
        r = _put("optyk_acme", _template_body())

    assert r.status_code == 201, r.text
    assert mock_genesis.call_args.kwargs["age_gate_exempt"] is True
    props = catalog_registry["optyk_acme"]
    assert props["template"] == "optyk"
    assert props["template-version"] == 1
    assert "grants-held-until-ms" not in props


def _assert_refused_with_nothing_written(r, db, catalog_registry, name, mock_genesis):
    assert r.status_code == 400, r.text
    assert "minimum age" in r.json()["detail"]
    assert name not in catalog_registry
    assert f"workspaces/{name}" not in db._store
    mock_genesis.assert_not_called()


def test_gated_create_without_a_template_is_refused_before_any_write(db, as_gated, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")

    with patch(GENESIS) as mock_genesis:
        r = _put("ws1", {"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]})

    _assert_refused_with_nothing_written(r, db, catalog_registry, "ws1", mock_genesis)


def test_gated_template_create_is_refused_when_the_account_has_another_workspace(
    db, as_gated, catalog_registry
):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")
    catalog_registry["optyk_first"] = {**_blank_props(), "billing-account-id": "acct1"}

    with patch(GENESIS) as mock_genesis:
        r = _put("optyk_second", _template_body())

    _assert_refused_with_nothing_written(r, db, catalog_registry, "optyk_second", mock_genesis)


def test_gated_template_retry_of_its_own_half_finished_create_is_allowed(
    db, as_gated, catalog_registry
):
    """A first attempt that stamped the namespace and then failed must not
    count as "another workspace" against its own retry."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")
    catalog_registry["optyk_acme"] = {**_blank_props(), "billing-account-id": "acct1"}

    with patch(GENESIS):
        r = _put("optyk_acme", _template_body())

    assert r.status_code == 201, r.text


@pytest.mark.parametrize(
    "members",
    [
        [{"identity": "admin1", "role": "owner"}, {"identity": "friend", "role": "reader"}],
        [{"identity": "someone-else", "role": "owner"}],
        [{"identity": "admin1", "role": "writer"}],
    ],
    ids=["extra-member", "not-the-caller", "not-owner"],
)
def test_gated_template_create_must_have_the_caller_as_sole_owner(
    db, as_gated, catalog_registry, members
):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")

    with patch(GENESIS) as mock_genesis:
        r = _put("optyk_acme", _template_body(members=members))

    _assert_refused_with_nothing_written(r, db, catalog_registry, "optyk_acme", mock_genesis)


def test_gated_template_create_may_not_bind_an_external_catalog(db, as_gated, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_gated("admin1")

    with patch(GENESIS) as mock_genesis:
        r = _put("optyk_acme", _template_body(catalog={"kind": "iceberg", "config": {}}))

    _assert_refused_with_nothing_written(r, db, catalog_registry, "optyk_acme", mock_genesis)


@pytest.mark.parametrize(
    "name,overrides,detail",
    [
        ("optyk_acme", {"template_version": 2}, "unknown workspace template"),
        ("optyk_acme", {"template": "nope"}, "unknown workspace template"),
        ("optyk_acme", {"template_version": None}, "must be given together"),
        ("acme", {}, "must be named optyk_"),
        ("optyk", {}, "must be named optyk_"),
        ("optykacme", {}, "must be named optyk_"),
        ("optyk_", {}, "must be named optyk_"),
        ("optyk_acme", {"template": None, "template_version": None}, "are kept for"),
        ("optyk_", {"template": None, "template_version": None}, "are kept for"),
    ],
)
def test_template_requests_are_validated(db, as_identity, catalog_registry, name, overrides, detail):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS) as mock_genesis:
        r = _put(name, _template_body(**overrides))

    assert r.status_code == 400, r.text
    assert detail in r.json()["detail"]
    mock_genesis.assert_not_called()
    assert name not in catalog_registry


@pytest.mark.parametrize("name", ["optyk", "optykacme", "acme_optyk_"])
def test_only_the_whole_template_prefix_is_kept(db, as_identity, catalog_registry, name):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")

    with patch(GENESIS):
        r = _put(name, _template_body(template=None, template_version=None))

    assert r.status_code == 201, r.text


def test_template_create_past_the_gate_records_the_template_and_holds_nothing(
    db, as_identity, catalog_registry
):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    as_identity("admin1")
    catalog_registry["other"] = {**_blank_props(), "billing-account-id": "acct1"}

    with patch(GENESIS) as mock_genesis:
        r = _put("optyk_acme", _template_body())

    assert r.status_code == 201, r.text
    assert mock_genesis.call_args.kwargs["age_gate_exempt"] is False
    props = catalog_registry["optyk_acme"]
    assert props["template"] == "optyk"
    assert "grants-held-until-ms" not in props


def test_a_passed_gate_is_not_a_gate(db, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    app.dependency_overrides[require_bearer_token] = lambda: {
        "sub": "admin1",
        "billing_eligible_at": int(_time.time() * 1000) - 1,
        "sudo_until": 9999999999,
    }
    try:
        with patch(GENESIS) as mock_genesis:
            r = _put("ws1", {"billing_account": "acct1", "members": [{"identity": "admin1", "role": "owner"}]})
    finally:
        app.dependency_overrides.pop(require_bearer_token, None)

    assert r.status_code == 201, r.text
    assert mock_genesis.call_args.kwargs["age_gate_exempt"] is False


# ---------------------------------------------------------------------------
# Sudo mode
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("template", [False, True])
def test_only_a_create_without_a_template_needs_sudo_mode(db, catalog_registry, template):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "admin1"}
    name = "optyk_acme" if template else "acme"
    body = _template_body()
    if not template:
        del body["template"], body["template_version"]
    try:
        with patch(GENESIS) as mock_genesis:
            r = _put(name, body)
    finally:
        app.dependency_overrides.pop(require_bearer_token, None)

    if template:
        assert r.status_code == 201, r.text
        return
    assert r.status_code == 403
    assert r.json()["detail"]["error"] == "sudo_required"
    assert r.json()["detail"]["action"] == "CREATE_WORKSPACE"
    assert name not in catalog_registry
    assert f"workspaces/{name}" not in db._store
    mock_genesis.assert_not_called()

"""Tests for `app/routes/v1/workspaces.py` (BILL-5/BILL-6).

Mounts `workspaces.router` on a small, self-contained FastAPI app (same
pattern as `test_members_endpoints.py`) and fakes out Firestore with
`tests/fakes.py`'s `FakeFirestore`.

The `opteryx_catalog.OpteryxCatalog` handle (the `catalogs` Firestore
database, holding lock/soft-delete state) is faked with `FakeCatalog` below
rather than the real class - see `app/workspaces.py`'s module docstring for
why: the installed `opteryx-catalog` pin predates the workspace lifecycle
methods this module calls, so a real `OpteryxCatalog()` construction would
either fail outright or (worse) silently no-op against a live Firestore
project. `app.routes.v1.workspaces.build_catalog` is monkeypatched to
return `FakeCatalog` instances instead, backed by an in-memory
`$properties`-shaped dict per workspace name, and the genesis policy
bootstrap (`create_genesis_policies`, formerly an HTTP call to
policy.opteryx's POL-2 endpoint) is patched out via `unittest.mock` so these
tests exercise workspace creation without also exercising policy writes.
"""

from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.workspaces import router
from app.workspaces import WorkspaceDeleted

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
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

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
    workspace-lifecycle surface `app/routes/v1/workspaces.py` touches:
    `$properties` state (via `_catalog_ref`, matching
    `app/workspaces.py:get_workspace_properties`'s private-attribute
    reach-in) and the two lifecycle methods. No lock/unlock methods: the
    lock is set from SQL against the workspace, not by this service, so
    tests seed `locked-by` into the props dict directly.
    """

    def __init__(self, workspace, props):
        self.workspace = workspace
        self._props = props

    @property
    def _catalog_ref(self):
        return _FakeCatalogRef(self._props)

    def soft_delete_workspace(self, author):
        self._props["deleted-at-ms"] = 1_000
        self._props["deleted-by"] = author

    def restore_workspace(self, author):
        self._props["deleted-at-ms"] = None
        self._props["deleted-by"] = None


@pytest.fixture
def catalog_registry(monkeypatch):
    """In-memory {workspace_name: $properties-shaped dict}, backing
    `FakeCatalog`. Return value lets a test seed lock/delete state directly
    (e.g. `catalog_registry["ws1"] = {"locked-by": "alice", ...}`) before
    exercising a route.
    """
    registry: dict[str, dict] = {}

    def _build_catalog(name, include_deleted=False):
        props = registry.setdefault(
            name,
            {"deleted-at-ms": None, "deleted-by": None, "locked-by": None, "locked-at-ms": None},
        )
        if not include_deleted and props.get("deleted-at-ms") is not None:
            raise WorkspaceDeleted(name)
        return FakeCatalog(name, props)

    monkeypatch.setattr("app.routes.v1.workspaces.build_catalog", _build_catalog)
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


def test_create_propagates_genesis_5xx_and_writes_nothing(db, as_identity):
    """A 5xx out of the genesis bootstrap (e.g. its Firestore read failing,
    which it reports as 504) propagates with its own status.

    This asserted 502 when genesis was an HTTP call, because any 5xx response
    from policy.opteryx was rewritten to "bad gateway". There is no gateway
    left to be bad - the status the bootstrap raises is the status the caller
    sees. What has not changed, and is the point of the test, is that a failed
    bootstrap leaves no `workspaces/{name}` document behind.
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
    assert "workspaces/ws1" not in db._store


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
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    names = [w["name"] for w in r.json()]
    assert names == ["ws1"]


def test_list_hides_soft_deleted_workspace_from_non_owner(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "deleted-at-ms": 1_000,
        "deleted-by": "owner1",
        "locked-by": None,
        "locked-at-ms": None,
    }
    as_identity("plain-member")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert r.json() == []


def test_list_shows_soft_deleted_workspace_to_its_owner(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "owner1", role="member")  # account role irrelevant; workspace role is
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "deleted-at-ms": 1_000,
        "deleted-by": "owner1",
        "locked-by": None,
        "locked-at-ms": None,
    }
    as_identity("owner1")

    r = client.get("/v1/accounts/acct1/workspaces", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    body = r.json()
    assert len(body) == 1
    assert body[0]["name"] == "ws1"
    assert body[0]["deleted_at_ms"] == 1_000


def test_list_reports_guards_default_on_when_unset(db, as_identity, catalog_registry):
    """A workspace nobody has configured is protected on both counts.

    The catalog's guards are tri-state and resolve unset -> ON, so the
    listing must not pass the raw absence through as "off".
    """
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {}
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
    catalog_registry["ws1"] = {"deletion_protection": False, "egress_protection": False}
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


def test_guard_properties_defaults_both_on_when_unset(db, as_identity, catalog_registry):
    catalog_registry["ws1"] = {}
    as_identity("owner1")

    with patch("app.routes.v1.workspaces._check_workspace_access", return_value=True):
        r = client.get("/v1/workspaces/ws1/properties", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200
    assert r.json()["deletion_protection"] is True
    assert r.json()["egress_protection"] is True


# ---------------------------------------------------------------------------
# DELETE /v1/workspaces/{name} - soft delete
# ---------------------------------------------------------------------------


def test_delete_requires_billing_admin(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member")
    _seed_workspace(db, "ws1", billing_account="acct1")
    as_identity("plain-member")

    r = client.delete("/v1/workspaces/ws1", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403


def test_delete_success(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(db, "ws1", billing_account="acct1")
    as_identity("admin1")

    r = client.delete("/v1/workspaces/ws1", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert catalog_registry["ws1"]["deleted-at-ms"] is not None
    assert catalog_registry["ws1"]["deleted-by"] == "admin1"


def test_delete_blocked_while_locked(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(db, "ws1", billing_account="acct1")
    catalog_registry["ws1"] = {
        "deleted-at-ms": None,
        "deleted-by": None,
        "locked-by": "owner1",
        "locked-at-ms": 1,
    }
    as_identity("admin1")

    r = client.delete("/v1/workspaces/ws1", headers={"Authorization": "Bearer t"})
    assert r.status_code == 423
    assert catalog_registry["ws1"]["deleted-at-ms"] is None


def test_delete_already_deleted_is_404(db, as_identity, catalog_registry):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1")
    _seed_workspace(db, "ws1", billing_account="acct1")
    catalog_registry["ws1"] = {
        "deleted-at-ms": 1,
        "deleted-by": "owner1",
        "locked-by": None,
        "locked-at-ms": None,
    }
    as_identity("admin1")

    r = client.delete("/v1/workspaces/ws1", headers={"Authorization": "Bearer t"})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# There are no lock/unlock endpoints. `locked-by` is opteryx-catalog's
# two-person asset lock, taken via `lock_workspace(author)`; this service only
# reads it, covered by `test_delete_blocked_while_locked` above and the
# `locked_by`/`locked_at_ms` assertions in the listing tests.
#
# It is NOT what `ALTER WORKSPACE <name> SET deletion_protection TO ON|OFF`
# writes - that is a separate `$properties` flag, enforced inside the catalog
# and reported by the listing since the guard fields were added. This note
# used to conflate the two, which is how consumers ended up reading the lock
# as if it were deletion protection.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# POST /v1/workspaces/{name}/restore
# ---------------------------------------------------------------------------


def test_restore_requires_owner(db, as_identity, catalog_registry):
    _seed_workspace(db, "ws1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "deleted-at-ms": 1,
        "deleted-by": "owner1",
        "locked-by": None,
        "locked-at-ms": None,
    }
    as_identity("not-an-owner")

    r = client.post("/v1/workspaces/ws1/restore", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403


def test_restore_success(db, as_identity, catalog_registry):
    _seed_workspace(db, "ws1", members=[{"identity": "owner1", "role": "owner"}])
    catalog_registry["ws1"] = {
        "deleted-at-ms": 1,
        "deleted-by": "owner1",
        "locked-by": None,
        "locked-at-ms": None,
    }
    as_identity("owner1")

    r = client.post("/v1/workspaces/ws1/restore", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert catalog_registry["ws1"]["deleted-at-ms"] is None


def test_restore_when_not_deleted_is_409(db, as_identity, catalog_registry):
    _seed_workspace(db, "ws1", members=[{"identity": "owner1", "role": "owner"}])
    as_identity("owner1")

    r = client.post("/v1/workspaces/ws1/restore", headers={"Authorization": "Bearer t"})
    assert r.status_code == 409

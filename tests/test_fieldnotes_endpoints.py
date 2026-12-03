"""`/v1/workspaces/{workspace}/fieldnotes[/{name}]`.

What these pin: who may read (anyone who can READ the workspace; anyone at all
for `demo`), who may write (a WRITE-capable grant over the whole workspace),
that an anonymous caller learns nothing about workspaces that need sign-in,
and that a stored fieldnote cannot name code or files outside the site's own.
"""

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.routes.v1.fieldnotes as route_module
from app.auth.deps import require_bearer_token
from app.routes.v1.fieldnotes import optional_bearer_token
from app.routes.v1.fieldnotes import router
from tests.fakes import FakeFirestore

app = FastAPI()
app.include_router(router)
client = TestClient(app)

WS = "erp"
DOC = {
    "title": "Sales",
    "description": "Weekly sales.",
    "cells": [
        {"id": "q", "type": "query", "dataset": "sales/orders", "where": []},
        {"id": "c", "type": "chart", "kind": "table", "from": "q"},
        {"type": "row", "cells": ["c"]},
    ],
}


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(route_module, "_get_firestore_client", lambda database="(default)": fake)

    def _read_catalog_properties(name):
        snap = fake.collection(name).document("$properties").get()
        return (snap.to_dict() or {}) if snap.exists else None

    monkeypatch.setattr(route_module, "read_catalog_properties", _read_catalog_properties)
    # SERVER_TIMESTAMP is a sentinel the fake would store as-is.
    monkeypatch.setattr(route_module.firestore, "SERVER_TIMESTAMP", None)
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        if identity is None:
            app.dependency_overrides[optional_bearer_token] = lambda: None
        else:
            app.dependency_overrides[optional_bearer_token] = lambda: {"sub": identity}
            app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.clear()


def _seed_workspace(db, name=WS):
    db.seed(f"{name}/$properties", {"billing-account-id": "acct-1", "timestamp-ms": 1})
    for principal, role, pattern in [
        ("olive", "owner", f"{name}.*"),
        ("adam", "reader", f"{name}.*"),
        ("wren", "writer", f"{name}.*"),
        ("nell", "reader", f"{name}.sales.*"),
        ("cole", "writer", f"{name}.sales.*"),  # writes one collection only
    ]:
        db.seed(
            f"{name}/$policies/access/seed-{principal}",
            {"principal": principal, "role": role, "pattern": pattern},
        )


def _seed_fieldnote(db, workspace, name, document=DOC):
    db.seed(
        f"{workspace}/$fieldnotes/items/{name}",
        {"definition": json.dumps(document), "title": document.get("title", "")},
    )


# --- reading -----------------------------------------------------------------


@pytest.mark.parametrize("identity", ["olive", "adam", "wren", "nell", "cole"])
def test_anyone_who_can_read_the_workspace_can_open_a_fieldnote(db, as_identity, identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity(identity)
    response = client.get(f"/v1/workspaces/{WS}/fieldnotes/sales")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["document"] == DOC
    assert body["can_edit"] is (identity in ("olive", "wren"))


def test_a_stranger_gets_the_same_404_for_a_real_and_a_missing_fieldnote(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("stranger")
    real = client.get(f"/v1/workspaces/{WS}/fieldnotes/sales")
    missing = client.get(f"/v1/workspaces/{WS}/fieldnotes/nope")
    no_workspace = client.get("/v1/workspaces/ghost/fieldnotes/sales")
    assert real.status_code == missing.status_code == no_workspace.status_code == 404
    assert real.json() == missing.json() == no_workspace.json()


def test_anonymous_is_401_for_any_workspace_that_needs_sign_in(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity(None)
    real = client.get(f"/v1/workspaces/{WS}/fieldnotes/sales")
    ghost = client.get("/v1/workspaces/ghost/fieldnotes/sales")
    assert real.status_code == ghost.status_code == 401
    assert real.json() == ghost.json()
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes").status_code == 401


def test_demo_fieldnotes_need_no_token(db, as_identity):
    _seed_fieldnote(db, "demo", "cve-trends")
    as_identity(None)
    response = client.get("/v1/workspaces/demo/fieldnotes/cve-trends")
    assert response.status_code == 200, response.text
    assert response.json()["can_edit"] is False
    listing = client.get("/v1/workspaces/demo/fieldnotes").json()
    assert [n["name"] for n in listing["fieldnotes"]] == ["cve-trends"]
    assert "document" not in listing["fieldnotes"][0]


def test_a_missing_demo_fieldnote_is_404(db, as_identity):
    as_identity(None)
    assert client.get("/v1/workspaces/demo/fieldnotes/nope").status_code == 404


# --- writing -----------------------------------------------------------------


@pytest.mark.parametrize("identity", ["olive", "wren"])
def test_a_whole_workspace_writer_can_save_and_delete(db, as_identity, identity):
    _seed_workspace(db)
    as_identity(identity)
    saved = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": DOC})
    assert saved.status_code == 200, saved.text
    stored = db.collection(WS).document("$fieldnotes").collection("items").document("sales").get()
    assert json.loads(stored.to_dict()["definition"]) == DOC
    assert stored.to_dict()["updated_by"] == identity
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").json()["document"] == DOC
    assert client.delete(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 204
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 404


@pytest.mark.parametrize("identity", ["adam", "nell", "cole"])
def test_readers_and_part_workspace_writers_cannot_save(db, as_identity, identity):
    _seed_workspace(db)
    as_identity(identity)
    response = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": DOC})
    assert response.status_code == 403
    assert client.delete(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 403


def test_a_stranger_cannot_tell_the_workspace_exists_by_saving(db, as_identity):
    _seed_workspace(db)
    as_identity("stranger")
    response = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": DOC})
    assert response.status_code == 404


def test_an_ordinary_user_cannot_write_demo(db, as_identity):
    as_identity("adam")
    response = client.put("/v1/workspaces/demo/fieldnotes/mine", json={"document": DOC})
    assert response.status_code == 403


@pytest.mark.parametrize(
    "document",
    [
        {"title": "x"},
        {"cells": [{"type": "nonsense", "id": "a"}]},
        {"cells": [{"type": "query", "id": "Bad-Id"}]},
        {"cells": [{"type": "query", "id": "a"}, {"type": "chart", "id": "a"}]},
        {"cells": [{"type": "js", "id": "a", "module": "https://evil.example/x.js"}]},
        {"cells": [{"type": "js", "id": "a", "module": "../runtime/x.js"}]},
        {"cells": [{"type": "data", "id": "a", "file": "//evil.example/x.json"}]},
        {"cells": [{"type": "markdown", "id": "a", "text": "x" * (300 * 1024)}]},
    ],
)
def test_a_bad_definition_is_refused(db, as_identity, document):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": document})
    assert response.status_code == 400, response.text


@pytest.mark.parametrize("name", ["new", "Bad", "a.b", "-x"])
def test_a_bad_name_is_refused(db, as_identity, name):
    _seed_workspace(db)
    as_identity("olive")
    response = client.put(f"/v1/workspaces/{WS}/fieldnotes/{name}", json={"document": DOC})
    assert response.status_code == 400


# --- the deprecated `/notebooks` alias (opteryx.app#573) ---------------------


def test_the_old_notebooks_path_still_reads_and_says_it_is_deprecated(db, as_identity):
    _seed_fieldnote(db, "demo", "cve")
    as_identity(None)
    one = client.get("/v1/workspaces/demo/notebooks/cve")
    assert one.status_code == 200, one.text
    assert one.json()["document"] == DOC
    assert one.headers["Deprecation"] == "true"
    assert one.headers["Link"] == '</v1/workspaces/demo/fieldnotes>; rel="successor-version"'
    listing = client.get("/v1/workspaces/demo/notebooks")
    assert listing.headers["Deprecation"] == "true"
    assert [n["name"] for n in listing.json()["notebooks"]] == ["cve"]
    assert "fieldnotes" not in listing.json()


def test_the_new_path_is_not_marked_deprecated(db, as_identity):
    _seed_fieldnote(db, "demo", "cve")
    as_identity(None)
    response = client.get("/v1/workspaces/demo/fieldnotes/cve")
    assert "Deprecation" not in response.headers
    assert "notebooks" not in client.get("/v1/workspaces/demo/fieldnotes").json()


def test_the_old_path_writes_to_the_new_storage(db, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    saved = client.put(f"/v1/workspaces/{WS}/notebooks/sales", json={"document": DOC})
    assert saved.status_code == 200, saved.text
    assert saved.headers["Deprecation"] == "true"
    stored = db.collection(WS).document("$fieldnotes").collection("items").document("sales").get()
    assert stored.exists
    assert (
        not db.collection(WS)
        .document("$notebooks")
        .collection("items")
        .document("sales")
        .get()
        .exists
    )
    deleted = client.delete(f"/v1/workspaces/{WS}/notebooks/sales")
    assert deleted.status_code == 204
    assert deleted.headers["Deprecation"] == "true"
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 404


def test_the_openapi_document_marks_only_the_old_paths_deprecated():
    paths = app.openapi()["paths"]
    for method in ("get", "put", "delete"):
        assert paths["/v1/workspaces/{workspace}/notebooks/{name}"][method]["deprecated"] is True
        assert "deprecated" not in paths["/v1/workspaces/{workspace}/fieldnotes/{name}"][method]
    assert paths["/v1/workspaces/{workspace}/notebooks"]["get"]["deprecated"] is True


def test_fieldnotes_is_an_allowed_origin_and_the_retired_notebooks_host_is_not():
    from app.middleware.cors import DEFAULT_CORS_ORIGINS

    assert "https://fieldnotes.opteryx.app" in DEFAULT_CORS_ORIGINS
    assert "https://notebooks.opteryx.app" not in DEFAULT_CORS_ORIGINS


# --- lineage: `reads` --------------------------------------------------------


def test_a_save_records_the_datasets_its_query_cells_read(db, as_identity):
    _seed_workspace(db)
    as_identity("olive")
    document = {
        "cells": [
            {"id": "b", "type": "query", "dataset": "sales/orders"},
            {"id": "a", "type": "query", "dataset": "crm/customers"},
            {"id": "c", "type": "query", "dataset": "sales/orders"},
            {"id": "m", "type": "js", "module": "x/y.js"},
        ]
    }
    assert (
        client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": document}).status_code
        == 200
    )
    stored = db.collection(WS).document("$fieldnotes").collection("items").document("sales").get()
    assert stored.to_dict()["reads"] == ["crm.customers", "sales.orders"]


@pytest.mark.parametrize("dataset", [None, "orders", "erp/sales/orders", "../x", "{input}"])
def test_a_query_cell_needs_a_collection_table_dataset(db, as_identity, dataset):
    _seed_workspace(db)
    as_identity("olive")
    cell = {"id": "q", "type": "query"}
    if dataset is not None:
        cell["dataset"] = dataset
    response = client.put(
        f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": {"cells": [cell]}}
    )
    assert response.status_code == 400, response.text


def test_every_shipped_seed_still_saves():
    """The site's own definitions must pass the stricter query-cell check."""
    import glob
    import os

    from app.routes.v1.fieldnotes import _validate

    root = os.path.join(os.path.dirname(__file__), "..", "..", "fieldnotes.opteryx")
    paths = glob.glob(os.path.join(root, "web", "fieldnotes", "*", "*.json")) + glob.glob(
        os.path.join(root, "seeds", "*", "*.json")
    )
    if not paths:
        pytest.skip("fieldnotes.opteryx is not checked out beside this repository")
    for path in paths:
        with open(path) as handle:
            _validate(json.load(handle))


# --- starring ----------------------------------------------------------------


def _stars(db, ws, principal):
    snap = db.collection(ws).document("$fieldnotes").collection("starred").document(principal).get()
    return snap.to_dict()["names"] if snap.exists else None


def test_a_reader_can_star_and_unstar_a_fieldnote(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "ops")
    as_identity("nell")
    assert client.put(f"/v1/workspaces/{WS}/fieldnotes/sales/favourite").status_code == 204
    assert client.put(f"/v1/workspaces/{WS}/fieldnotes/ops/favourite").status_code == 204
    assert client.put(f"/v1/workspaces/{WS}/fieldnotes/ops/favourite").status_code == 204
    assert _stars(db, WS, "nell") == ["ops", "sales"]
    assert client.delete(f"/v1/workspaces/{WS}/fieldnotes/ops/favourite").status_code == 204
    assert _stars(db, WS, "nell") == ["sales"]
    assert client.delete(f"/v1/workspaces/{WS}/fieldnotes/sales/favourite").status_code == 204
    assert _stars(db, WS, "nell") is None


def test_starring_needs_the_same_access_as_opening(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("stranger")
    real = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales/favourite")
    missing = client.put(f"/v1/workspaces/{WS}/fieldnotes/nope/favourite")
    assert real.status_code == missing.status_code == 404
    assert real.json() == missing.json()
    as_identity("adam")
    assert client.put(f"/v1/workspaces/{WS}/fieldnotes/nope/favourite").status_code == 404


def test_deleting_a_fieldnote_takes_it_off_every_star_list(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "ops")
    for who in ("adam", "nell"):
        as_identity(who)
        client.put(f"/v1/workspaces/{WS}/fieldnotes/sales/favourite")
    as_identity("adam")
    client.put(f"/v1/workspaces/{WS}/fieldnotes/ops/favourite")
    as_identity("olive")
    assert client.delete(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 204
    assert _stars(db, WS, "adam") == ["ops"]
    assert _stars(db, WS, "nell") is None


# --- published to anonymous ---------------------------------------------------
# An owner publishes a fieldnote by granting `anonymous` READ on
# `{workspace}.fieldnotes.{name}` (opteryx_access.fieldnote_resource). Then
# anyone opens THAT fieldnote, and nothing else in the workspace.


def _publish(db, pattern, role="reader", workspace=WS):
    db.seed(
        f"{workspace}/$policies/access/anon-{pattern}",
        {"principal": "anonymous", "role": role, "pattern": pattern},
    )


@pytest.mark.parametrize("identity", [None, "stranger"])
def test_a_published_fieldnote_opens_for_anyone(db, as_identity, identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _publish(db, f"{WS}.fieldnotes.sales")
    as_identity(identity)
    response = client.get(f"/v1/workspaces/{WS}/fieldnotes/sales")
    assert response.status_code == 200, response.text
    assert response.json()["document"] == DOC
    assert response.json()["can_edit"] is False


def test_publishing_one_fieldnote_does_not_open_the_others(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "payroll")
    _publish(db, f"{WS}.fieldnotes.sales")
    as_identity(None)
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/payroll").status_code == 401
    as_identity("stranger")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/payroll").status_code == 404


@pytest.mark.parametrize("identity", [None, "stranger"])
def test_a_non_reader_lists_only_the_published_fieldnotes(db, as_identity, identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "payroll")
    _publish(db, f"{WS}.fieldnotes.sales")
    as_identity(identity)
    listing = client.get(f"/v1/workspaces/{WS}/fieldnotes")
    assert listing.status_code == 200, listing.text
    assert [n["name"] for n in listing.json()["fieldnotes"]] == ["sales"]
    assert listing.json()["can_edit"] is False


def test_a_workspace_reader_still_lists_every_fieldnote(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "payroll")
    _publish(db, f"{WS}.fieldnotes.sales")
    as_identity("adam")
    listing = client.get(f"/v1/workspaces/{WS}/fieldnotes").json()
    assert [n["name"] for n in listing["fieldnotes"]] == ["payroll", "sales"]


def test_publishing_data_does_not_publish_fieldnotes(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _publish(db, f"{WS}.sales.*")
    as_identity(None)
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 401
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes").status_code == 401


def test_the_fieldnotes_collection_publishes_hyphenated_names(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "weekly-sales")
    _publish(db, f"{WS}.fieldnotes.*")
    as_identity(None)
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/weekly-sales").status_code == 200


def test_an_owner_policy_for_anonymous_still_only_reads(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    # Written around opteryx-access's reader-only rule: still only READ, and
    # the read it gives is the fieldnote's - but never an edit.
    _publish(db, f"{WS}.fieldnotes.sales", role="owner")
    as_identity(None)
    response = client.get(f"/v1/workspaces/{WS}/fieldnotes/sales")
    assert response.status_code == 200
    assert response.json()["can_edit"] is False


def test_anonymous_cannot_save_or_delete_a_published_fieldnote(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _publish(db, f"{WS}.fieldnotes.sales")
    as_identity("stranger")
    put = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": DOC})
    delete = client.delete(f"/v1/workspaces/{WS}/fieldnotes/sales")
    assert put.status_code == delete.status_code == 404
    assert (
        db.collection(WS).document("$fieldnotes").collection("items").document("sales").get().exists
    )

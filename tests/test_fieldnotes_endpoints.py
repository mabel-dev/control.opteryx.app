"""`/v1/workspaces/{workspace}/fieldnotes[/{name}]`.

What these pin: who may read (per fieldnote: a grant on the fieldnote itself,
or, signed in, the caller's own READ on every dataset it reads; anyone at all
for a workspace whose data is published to `anonymous`, as `public`'s is), who
may write (a WRITE-capable grant over the whole workspace),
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


def _seed_fieldnote(db, workspace, name, document=DOC, reads=None):
    """Stored as a save stores it, `reads` included (`reads=[]` for one
    saved before they were recorded)."""
    db.seed(
        f"{workspace}/$fieldnotes/items/{name}",
        {
            "definition": json.dumps(document),
            "title": document.get("title", ""),
            "reads": route_module.reads_of(document) if reads is None else reads,
        },
    )


PAYROLL = {
    "title": "Payroll",
    "cells": [{"id": "q", "type": "query", "dataset": "hr/payroll", "where": []}],
}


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


def _seed_public(db):
    """`public` as it is live: an ordinary workspace whose data is published to
    `anonymous` with a reader policy over the whole of it."""
    db.seed("public/$properties", {"billing-account-id": "acct-1", "timestamp-ms": 1})
    db.seed(
        "public/$policies/access/seed-anonymous",
        {"principal": "anonymous", "role": "reader", "pattern": "public.*"},
    )


def test_public_fieldnotes_need_no_token(db, as_identity):
    _seed_public(db)
    _seed_fieldnote(db, "public", "cve-trends")
    as_identity(None)
    response = client.get("/v1/workspaces/public/fieldnotes/cve-trends")
    assert response.status_code == 200, response.text
    assert response.json()["can_edit"] is False
    listing = client.get("/v1/workspaces/public/fieldnotes").json()
    assert [n["name"] for n in listing["fieldnotes"]] == ["cve-trends"]
    assert "document" not in listing["fieldnotes"][0]


def test_demo_fieldnotes_reach_nobody(db, as_identity):
    # `demo` was dropped; the name is reserved and nothing in it is readable,
    # not even a fieldnote left behind in it.
    _seed_fieldnote(db, "demo", "cve-trends")
    as_identity(None)
    assert client.get("/v1/workspaces/demo/fieldnotes/cve-trends").status_code == 401
    assert client.get("/v1/workspaces/demo/fieldnotes").status_code == 401
    as_identity("adam")
    assert client.get("/v1/workspaces/demo/fieldnotes/cve-trends").status_code == 404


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
    # 404, not 403: `demo` reaches nobody, so it is answered as if absent.
    assert response.status_code == 404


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
    _seed_public(db)
    _seed_fieldnote(db, "public", "cve")
    as_identity(None)
    one = client.get("/v1/workspaces/public/notebooks/cve")
    assert one.status_code == 200, one.text
    assert one.json()["document"] == DOC
    assert one.headers["Deprecation"] == "true"
    assert one.headers["Link"] == '</v1/workspaces/public/fieldnotes>; rel="successor-version"'
    listing = client.get("/v1/workspaces/public/notebooks")
    assert listing.headers["Deprecation"] == "true"
    assert [n["name"] for n in listing.json()["notebooks"]] == ["cve"]
    assert "fieldnotes" not in listing.json()


def test_the_new_path_is_not_marked_deprecated(db, as_identity):
    _seed_public(db)
    _seed_fieldnote(db, "public", "cve")
    as_identity(None)
    response = client.get("/v1/workspaces/public/fieldnotes/cve")
    assert "Deprecation" not in response.headers
    assert "notebooks" not in client.get("/v1/workspaces/public/fieldnotes").json()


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


def test_a_finding_cell_saves(db, as_identity):
    """A sentence about the data, filled from a row (fieldnotes' findings)."""
    _seed_workspace(db)
    as_identity("olive")
    doc = {
        "title": "Sales",
        "question": "Are sales growing?",
        "freshness": "q",
        "cells": DOC["cells"]
        + [{"id": "headline", "type": "finding", "role": "headline", "from": "q", "variants": {"none": "No sales yet."}}],
    }
    saved = client.put(f"/v1/workspaces/{WS}/fieldnotes/sales", json={"document": doc})
    assert saved.status_code == 200, saved.text
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").json()["document"] == doc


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


# --- per fieldnote, by what it reads ------------------------------------------
# A grant anywhere in a workspace used to open every fieldnote in it. Now a
# signed-in caller opens the ones whose every dataset their OWN grants read.


def test_a_narrow_reader_opens_only_the_fieldnotes_over_what_they_read(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "payroll", PAYROLL)
    as_identity("nell")  # reader of erp.sales.* only
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 200
    hidden = client.get(f"/v1/workspaces/{WS}/fieldnotes/payroll")
    missing = client.get(f"/v1/workspaces/{WS}/fieldnotes/nope")
    assert hidden.status_code == missing.status_code == 404
    assert hidden.json() == missing.json()
    listing = client.get(f"/v1/workspaces/{WS}/fieldnotes").json()
    assert [n["name"] for n in listing["fieldnotes"]] == ["sales"]


def test_every_dataset_must_be_readable_not_just_one(db, as_identity):
    _seed_workspace(db)
    both = {
        "cells": [
            {"id": "a", "type": "query", "dataset": "sales/orders", "where": []},
            {"id": "b", "type": "query", "dataset": "hr/payroll", "where": []},
        ]
    }
    _seed_fieldnote(db, WS, "mixed", both)
    as_identity("nell")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/mixed").status_code == 404
    as_identity("adam")  # reader of erp.*
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/mixed").status_code == 200


def test_one_with_no_recorded_reads_needs_the_whole_workspace(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "old", reads=[])
    as_identity("nell")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/old").status_code == 404
    as_identity("adam")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/old").status_code == 200


def test_public_data_does_not_open_its_fieldnotes_to_a_signed_in_caller(db, as_identity):
    """The `opteryx` case: `opteryx.benchmarks.*` is published to anonymous,
    so every account reads it - which must not open the workspace's
    fieldnotes, even the ones over it, unless they are published too."""
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    _seed_fieldnote(db, WS, "payroll", PAYROLL)
    _publish(db, f"{WS}.sales.*")
    as_identity("stranger")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 404
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes").status_code == 404
    _publish(db, f"{WS}.fieldnotes.sales")
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/sales").status_code == 200
    listing = client.get(f"/v1/workspaces/{WS}/fieldnotes").json()
    assert [n["name"] for n in listing["fieldnotes"]] == ["sales"]
    assert client.get(f"/v1/workspaces/{WS}/fieldnotes/payroll").status_code == 404


def test_a_grant_on_the_fieldnote_itself_opens_it(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "payroll", PAYROLL)
    db.seed(
        f"{WS}/$policies/access/seed-fay",
        {"principal": "fay", "role": "reader", "pattern": f"{WS}.fieldnotes.payroll"},
    )
    as_identity("fay")
    response = client.get(f"/v1/workspaces/{WS}/fieldnotes/payroll")
    assert response.status_code == 200
    assert response.json()["can_edit"] is False


# --- versions, conflicts and history -----------------------------------------

URL = f"/v1/workspaces/{WS}/fieldnotes/sales"


def _titled(title):
    return {**DOC, "title": title}


def _save(title, **extra):
    return client.put(URL, json={"document": _titled(title), **extra})


def test_a_save_from_the_current_version_goes_through(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("wren")
    version = client.get(URL).json()["version"]
    saved = _save("Two", base_version=version)
    assert saved.status_code == 200, saved.text
    assert saved.json()["previous_version"] == version
    now = client.get(URL).json()
    assert now["title"] == "Two"
    assert now["version"] == saved.json()["version"] != version


def test_a_save_from_an_old_version_is_refused_and_writes_nothing(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("wren")
    old = client.get(URL).json()["version"]
    current = _save("Theirs").json()["version"]
    refused = _save("Mine", base_version=old)
    assert refused.status_code == 409
    assert refused.json()["detail"]["version"] == current
    assert refused.json()["detail"]["updated_by"] == "wren"
    assert client.get(URL).json()["title"] == "Theirs"


def test_a_save_from_a_version_since_deleted_does_not_bring_it_back(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("wren")
    version = client.get(URL).json()["version"]
    client.delete(URL)
    assert _save("Mine", base_version=version).status_code == 409
    assert client.get(URL).status_code == 404


def test_a_save_that_lands_mid_flight_is_seen(db, as_identity):
    _seed_workspace(db)
    _seed_fieldnote(db, WS, "sales")
    as_identity("wren")
    version = client.get(URL).json()["version"]
    db.interleave(lambda: _seed_fieldnote(db, WS, "sales", _titled("Theirs")))
    assert _save("Mine", base_version=version).status_code == 409
    assert client.get(URL).json()["title"] == "Theirs"


def test_what_a_save_replaces_can_be_read_and_saved_again(db, as_identity):
    _seed_workspace(db)
    as_identity("wren")
    first = _save("One").json()
    assert first["previous_version"] is None
    _save("Two")
    _save("Three")
    versions = client.get(f"{URL}/history").json()["versions"]
    assert [v["title"] for v in versions] == ["Two", "One"]
    assert versions[1]["version"] == first["version"]
    assert versions[1]["saved_by"] == "wren"
    old = client.get(f"{URL}/history/{first['version']}").json()["document"]
    assert old == _titled("One")
    assert client.put(URL, json={"document": old}).json()["version"] == first["version"]
    assert client.get(URL).json()["title"] == "One"
    assert client.get(f"{URL}/history/nope").status_code == 404


def test_saving_the_same_thing_again_adds_no_history(db, as_identity):
    _seed_workspace(db)
    as_identity("wren")
    _save("One")
    _save("One")
    assert client.get(f"{URL}/history").json()["versions"] == []


def test_history_is_bounded_by_count_and_size(db, as_identity, monkeypatch):
    _seed_workspace(db)
    as_identity("wren")
    monkeypatch.setattr(route_module, "MAX_HISTORY", 3)
    for i in range(6):
        _save(f"T{i}")
    titles = [v["title"] for v in client.get(f"{URL}/history").json()["versions"]]
    assert titles == ["T4", "T3", "T2"]
    monkeypatch.setattr(route_module, "MAX_HISTORY_BYTES", 1)
    _save("T6")
    assert client.get(f"{URL}/history").json()["versions"] == []


@pytest.mark.parametrize("identity, expected", [("adam", 403), ("cole", 403), ("stranger", 404)])
def test_history_is_for_those_who_may_save(db, as_identity, identity, expected):
    _seed_workspace(db)
    as_identity("wren")
    first = _save("One").json()["version"]
    _save("Two")
    as_identity(identity)
    assert client.get(f"{URL}/history").status_code == expected
    assert client.get(f"{URL}/history/{first}").status_code == expected


def test_deleting_a_fieldnote_deletes_its_history(db, as_identity):
    _seed_workspace(db)
    as_identity("wren")
    _save("One")
    _save("Two")
    client.delete(URL)
    _save("New")
    assert client.get(f"{URL}/history").json()["versions"] == []


def test_a_listing_and_a_read_do_not_carry_history(db, as_identity):
    _seed_workspace(db)
    as_identity("wren")
    _save("One")
    _save("Two")
    assert "history" not in client.get(URL).json()
    assert "history" not in client.get(f"/v1/workspaces/{WS}/fieldnotes").json()["fieldnotes"][0]

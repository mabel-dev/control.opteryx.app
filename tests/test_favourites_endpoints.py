"""`PUT` / `DELETE /v1/workspaces/{name}/favourite`.

What these pin is the ROUTE's contract, not the library's - the document's
shape, path and normalisation are `opteryx_catalog`'s and are tested there.
Here: who may star (anyone who can READ, however narrowly, plus the two
implicit workspaces), that the star is always the CALLER's (the identity
comes from the token, never the request, and a wildcard grant decides who
may star but never whose star it is), that "no such workspace" and "not
yours" are one indistinguishable answer, and that both verbs are idempotent.

The library is a fake, like `FakeBindingLib` in the catalog tests and for the
same reason: the installed opteryx-catalog may pre-date the module, which is
exactly why the route imports it lazily. The fake writes to the same
FakeFirestore at the documented path so a test can assert on storage.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.favourites import router
import app.routes.v1.favourites as route_module
from tests.fakes import FakeFirestore

app = FastAPI()
app.include_router(router)
client = TestClient(app)

WS = "erp"


# ---------------------------------------------------------------------------
# Fakes / fixtures
# ---------------------------------------------------------------------------


class FakeFavouritesLib:
    """In-memory double of opteryx_catalog.favourites' two writers.

    Records the RAW identity the route handed it - normalisation is the
    library's job, and a test here must be able to see that the route did not
    try to do it first. Normalises on the way to storage the way the real one
    does, so the Firestore path a test asserts on is the documented one.
    """

    def __init__(self, db):
        self.db = db
        self.calls = []

    def _ref(self, workspace, principal):
        if principal.strip() == "*":
            raise ValueError("the wildcard principal cannot star a workspace")
        return (
            self.db.collection(workspace)
            .document("$favourites")
            .collection("starred")
            .document(principal.strip().lower())
        )

    def star(self, db, workspace, principal):
        self.calls.append(("star", workspace, principal))
        self._ref(workspace, principal).set({"starred_at_ms": 1})

    def unstar(self, db, workspace, principal):
        self.calls.append(("unstar", workspace, principal))
        self._ref(workspace, principal).delete()


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(route_module, "_get_firestore_client", lambda database="(default)": fake)

    def _read_catalog_properties(name):
        snap = fake.collection(name).document("$properties").get()
        return (snap.to_dict() or {}) if snap.exists else None

    monkeypatch.setattr(route_module, "read_catalog_properties", _read_catalog_properties)
    return fake


@pytest.fixture
def lib(db, monkeypatch):
    fake = FakeFavouritesLib(db)
    monkeypatch.setattr(route_module, "_favourites_lib", lambda: fake)
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_workspace(db, name=WS, grants=None):
    db.seed(f"{name}/$properties", {"billing-account-id": "acct-1", "timestamp-ms": 1})
    grants = grants if grants is not None else [
        ("olive", "owner", f"{name}.*"),
        ("adam", "reader", f"{name}.*"),
        ("wren", "writer", f"{name}.*"),
        ("nell", "reader", f"{name}.sales.*"),  # scoped to one collection
    ]
    for principal, role, pattern in grants:
        db.seed(
            f"{name}/$policies/access/seed-{principal}",
            {"principal": principal, "role": role, "pattern": pattern},
        )


def _star_doc(db, name, principal):
    return db.collection(name).document("$favourites").collection("starred").document(principal).get()


# ---------------------------------------------------------------------------
# Who may star: anyone who can READ, however narrowly
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("identity", ["olive", "adam", "wren", "nell"])
def test_anyone_with_a_read_capable_grant_may_star(db, lib, as_identity, identity):
    _seed_workspace(db)
    as_identity(identity)
    response = client.put(f"/v1/workspaces/{WS}/favourite")
    assert response.status_code == 204, response.text
    assert lib.calls == [("star", WS, identity)]
    assert _star_doc(db, WS, identity).exists


def test_a_stranger_is_404_and_nothing_is_written(db, lib, as_identity):
    _seed_workspace(db)
    as_identity("stranger")
    response = client.put(f"/v1/workspaces/{WS}/favourite")
    assert response.status_code == 404
    assert response.json()["detail"] == route_module._NOT_FOUND_OR_NOT_VISIBLE
    assert lib.calls == []


def test_a_stranger_cannot_tell_a_real_workspace_from_a_missing_one(db, lib, as_identity):
    # Same status, same detail: these routes must not be a name oracle.
    _seed_workspace(db)
    as_identity("stranger")
    real = client.put(f"/v1/workspaces/{WS}/favourite")
    missing = client.put("/v1/workspaces/no-such-workspace/favourite")
    assert (real.status_code, real.json()) == (missing.status_code, missing.json())


def test_a_reserved_name_is_not_a_workspace(db, lib, as_identity):
    db.seed(f"{WS}/$properties", {route_module.CATALOG_RESERVED_MARKER: True})
    as_identity("olive")
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 404
    assert lib.calls == []


# ---------------------------------------------------------------------------
# Whose star it is: always the caller's
# ---------------------------------------------------------------------------


def test_a_wildcard_grant_lets_you_star_but_the_star_is_yours(db, lib, as_identity):
    """A `*`-principal reader grant shows the workspace in every human's tree,
    so every human may star it. But the star written is keyed by the CALLER,
    never by `*` - a wildcard star would be every user's star at once."""
    _seed_workspace(db, grants=[("*", "reader", f"{WS}.*")])
    as_identity("anyone")
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 204
    assert lib.calls == [("star", WS, "anyone")]
    assert _star_doc(db, WS, "anyone").exists
    assert not _star_doc(db, WS, "*").exists


def test_the_identity_comes_from_the_token_and_is_handed_to_the_library_raw(db, lib, as_identity):
    # The route does not normalise; the library owns that and is tested
    # there. What the route guarantees is that what it passes is the token's
    # subject, untouched.
    _seed_workspace(db, grants=[("adam", "reader", f"{WS}.*")])
    as_identity("Adam")
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 204
    assert lib.calls == [("star", WS, "Adam")]
    assert _star_doc(db, WS, "adam").exists  # the fake normalises like the real one


def test_a_grant_matched_case_insensitively_still_admits_the_caller(db, lib, as_identity):
    # `_workspace_policies` matches principals by normalised value; so does
    # this route, or a grant written before casefolding would refuse its owner.
    _seed_workspace(db, grants=[("ADAM", "reader", f"{WS}.*")])
    as_identity("adam")
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 204


# ---------------------------------------------------------------------------
# The implicit workspaces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["public", "personal"])
def test_public_and_personal_are_starrable_with_no_grants_and_no_properties_doc(
    db, lib, as_identity, name
):
    as_identity("adam")
    assert client.put(f"/v1/workspaces/{name}/favourite").status_code == 204
    assert lib.calls == [("star", name, "adam")]


# ---------------------------------------------------------------------------
# Idempotency, both directions
# ---------------------------------------------------------------------------


def test_starring_twice_is_one_star(db, lib, as_identity):
    _seed_workspace(db)
    as_identity("adam")
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 204
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 204
    starred = list(db.collection(WS).document("$favourites").collection("starred").stream())
    assert [d.id for d in starred] == ["adam"]


def test_unstar_removes_it_and_unstarring_nothing_is_still_204(db, lib, as_identity):
    _seed_workspace(db)
    as_identity("adam")
    client.put(f"/v1/workspaces/{WS}/favourite")
    assert _star_doc(db, WS, "adam").exists

    assert client.delete(f"/v1/workspaces/{WS}/favourite").status_code == 204
    assert not _star_doc(db, WS, "adam").exists
    assert client.delete(f"/v1/workspaces/{WS}/favourite").status_code == 204


def test_unstar_is_gated_exactly_like_star(db, lib, as_identity):
    _seed_workspace(db)
    as_identity("stranger")
    assert client.delete(f"/v1/workspaces/{WS}/favourite").status_code == 404
    assert lib.calls == []


# ---------------------------------------------------------------------------
# Degrading ahead of the library, and without a token
# ---------------------------------------------------------------------------


def test_an_installed_catalog_without_the_module_is_501_not_404(db, as_identity, monkeypatch):
    # 501 BEFORE the workspace lookup: a missing release must say so, not
    # masquerade as a missing workspace.
    from fastapi import HTTPException

    def _missing():
        raise HTTPException(status_code=501, detail="needs opteryx-catalog >= 0.4.165")

    monkeypatch.setattr(route_module, "_favourites_lib", _missing)
    as_identity("olive")
    response = client.put("/v1/workspaces/no-such-workspace/favourite")
    assert response.status_code == 501


def test_no_bearer_token_is_401(db, lib):
    assert client.put(f"/v1/workspaces/{WS}/favourite").status_code == 401
    assert lib.calls == []

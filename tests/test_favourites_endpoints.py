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


def test_personal_is_starrable_with_no_grants_and_no_properties_doc(db, lib, as_identity):
    as_identity("adam")
    assert client.put("/v1/workspaces/personal/favourite").status_code == 204
    assert lib.calls == [("star", "personal", "adam")]


def test_public_is_starrable_through_its_anonymous_policy(db, lib, as_identity):
    # `public` is an ordinary workspace (no implicit grant): it has a properties
    # document, and a caller with no grant of their own reads it through the
    # `anonymous` reader policy.
    _seed_workspace(db, "public", grants=[("anonymous", "reader", "public.*")])
    as_identity("adam")
    assert client.put("/v1/workspaces/public/favourite").status_code == 204
    assert lib.calls == [("star", "public", "adam")]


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


# ---------------------------------------------------------------------------
# How many stars a workspace has
# ---------------------------------------------------------------------------


class FakeCountingLib(FakeFavouritesLib):
    """Adds the listing half. Reads the same FakeFirestore the writers use,
    so a test can star through the route and then count."""

    def starred_principals(self, db, workspace):
        coll = self.db.collection(workspace).document("$favourites").collection("starred")
        return sorted(doc.id for doc in coll.stream())


@pytest.fixture
def counting_lib(db, monkeypatch):
    fake = FakeCountingLib(db)
    monkeypatch.setattr(route_module, "_favourites_lib", lambda: fake)
    monkeypatch.setattr(route_module, "favourites", fake, raising=False)
    import sys
    import types

    module = types.ModuleType("opteryx_catalog.favourites")
    module.starred_principals = fake.starred_principals
    monkeypatch.setitem(sys.modules, "opteryx_catalog.favourites", module)
    import opteryx_catalog

    monkeypatch.setattr(opteryx_catalog, "favourites", module, raising=False)
    return fake


def _count(db, name=WS):
    return route_module.live_star_count(db, name)


def test_the_count_is_what_it_says_for_nobody_one_and_several(db, counting_lib):
    _seed_workspace(db)
    assert _count(db) == 0
    counting_lib.star(db, WS, "olive")
    assert _count(db) == 1
    counting_lib.star(db, WS, "adam")
    counting_lib.star(db, WS, "nell")
    assert _count(db) == 3


def test_a_revoked_persons_leftover_star_is_not_counted(db, counting_lib):
    """Revoking access does not delete the star - nothing sweeps them. A raw
    document count would drift upward forever and report people who cannot
    open the workspace at all, so the count is filtered against live grants."""
    _seed_workspace(db)
    counting_lib.star(db, WS, "adam")
    counting_lib.star(db, WS, "olive")
    assert _count(db) == 2

    # adam's grant is revoked; his star document stays behind.
    db._store.pop(f"{WS}/$policies/access/seed-adam")
    assert counting_lib.starred_principals(db, WS) == ["adam", "olive"]  # still on disk
    assert _count(db) == 1  # but not counted


def test_a_wildcard_grant_makes_every_starrers_star_count(db, counting_lib):
    # `*` reader means anyone may read it, so anyone's star is a live one.
    _seed_workspace(db, grants=[("*", "reader", f"{WS}.*")])
    counting_lib.star(db, WS, "someone")
    counting_lib.star(db, WS, "someone-else")
    assert _count(db) == 2


def test_a_collection_scoped_reader_counts(db, counting_lib):
    # Same rule as who may star: seeing the workspace at all is enough.
    _seed_workspace(db, grants=[("nell", "reader", f"{WS}.sales.*")])
    counting_lib.star(db, WS, "nell")
    assert _count(db) == 1


def test_an_old_library_answers_none_so_the_field_can_be_omitted(db, monkeypatch):
    """None, not 0: "nobody has starred this" and "this deployment cannot
    say" are different things to show a workspace owner."""
    import sys

    import opteryx_catalog

    monkeypatch.delitem(sys.modules, "opteryx_catalog.favourites", raising=False)
    monkeypatch.delattr(opteryx_catalog, "favourites", raising=False)
    real_import = __import__

    def _no_favourites(name, *args, **kwargs):
        if name == "opteryx_catalog" and args and args[2] and "favourites" in args[2]:
            raise ImportError("no favourites module")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", _no_favourites)
    assert _count(db) is None


def test_a_failing_listing_is_none_not_a_wrong_number(db, monkeypatch):
    import sys
    import types

    module = types.ModuleType("opteryx_catalog.favourites")

    def _boom(db_, workspace):
        raise RuntimeError("firestore hiccup")

    module.starred_principals = _boom
    monkeypatch.setitem(sys.modules, "opteryx_catalog.favourites", module)
    import opteryx_catalog

    monkeypatch.setattr(opteryx_catalog, "favourites", module, raising=False)
    assert _count(db) is None


def test_unreadable_grants_count_nobody_rather_than_everybody(db, counting_lib, monkeypatch):
    # Fail closed: if the grants cannot be read, no star can be shown to be
    # live, so the count is 0 - never the raw number of documents.
    _seed_workspace(db)
    counting_lib.star(db, WS, "olive")

    import app.routes.v1.access as access_module

    def _boom(db_, workspace):
        raise RuntimeError("grants unavailable")

    monkeypatch.setattr(access_module, "_workspace_policies", _boom)
    assert _count(db) == 0


def _state(db, identity, name=WS):
    return route_module.star_state(db, name, identity)


def test_star_state_answers_the_count_and_whether_it_is_yours(db, counting_lib):
    _seed_workspace(db)
    assert _state(db, "olive") == (0, False)

    counting_lib.star(db, WS, "adam")
    assert _state(db, "olive") == (1, False)  # someone else's star
    assert _state(db, "adam") == (1, True)

    counting_lib.star(db, WS, "olive")
    assert _state(db, "olive") == (2, True)


def test_your_own_star_is_matched_however_it_is_cased(db, counting_lib):
    _seed_workspace(db)
    counting_lib.star(db, WS, "Olive")
    assert _state(db, "OLIVE") == (1, True)


def test_a_revoked_person_is_not_counted_but_still_sees_their_own_star(db, counting_lib):
    """The count is what is LIVE; `starred` is what is YOURS, and the two are
    answered separately on purpose.

    adam starred it and was then revoked. His star is still his - the button
    he would see reads "Starred" - but it counts for nobody, so the number
    both he and olive see is 1: olive alone."""
    _seed_workspace(db)
    counting_lib.star(db, WS, "adam")
    counting_lib.star(db, WS, "olive")
    db._store.pop(f"{WS}/$policies/access/seed-adam")

    assert _state(db, "olive") == (1, True)
    # adam: still starred by him, still not counted.
    assert _state(db, "adam") == (1, True)

    # And with only the revoked person's star on it, the count is zero while
    # he alone still sees it as starred.
    db._store.pop(f"{WS}/$favourites/starred/olive")
    assert _state(db, "adam") == (0, True)
    assert _state(db, "olive") == (0, False)


def test_when_the_count_is_unknown_starred_is_false_not_unknown(db, monkeypatch):
    # The page hides the control entirely in this state, so False is never
    # rendered - but the pair must not disagree, and a caller that cannot
    # learn the count cannot use the write endpoint either.
    import sys

    import opteryx_catalog

    monkeypatch.delitem(sys.modules, "opteryx_catalog.favourites", raising=False)
    monkeypatch.delattr(opteryx_catalog, "favourites", raising=False)
    real_import = __import__

    def _no_favourites(name, *args, **kwargs):
        if name == "opteryx_catalog" and args and args[2] and "favourites" in args[2]:
            raise ImportError("no favourites module")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", _no_favourites)
    assert _state(db, "olive") == (None, False)

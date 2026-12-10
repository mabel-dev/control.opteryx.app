"""Who can SEE a workspace -- `read_capable` / `can_read_workspace`.

This is the weakest of the three authority questions `app/routes/v1/access.py`
answers, and the one with the widest blast radius: it gates
`GET /v1/workspaces/{name}/catalog` (workspace_catalog.py:2619) and every
favourites route. A regression that widens it does not produce an error anyone
would notice -- it silently shows one tenant's workspace to another.

The suite already exercised these functions incidentally, through the
favourites and catalog routes. What it did not do was state the properties
directly, which means a change to `read_capable` would be caught only if it
happened to break a route test's fixture. The properties below come from
permissions-test-plan §"pattern scoping" -- chiefly "a grant on
`<ws>.<collection>.*` must not confer any access to a different collection in
the same workspace", generalised here to the workspace level, which is the
level this service decides at.

Hermetic: `FakeFirestore` from `tests/fakes.py`, no live Firestore.
"""

import pytest

from app.models.policy import ROLES as CONTROL_ROLES
from app.routes.v1 import access
from tests.fakes import FakeFirestore


def seed_grant(db, workspace, principal, role, pattern=None):
    """Write a policy where the route code reads them from:
    `{workspace}/$policies/access/{id}`."""
    doc_id = f"{principal}-{role}".replace("*", "wildcard")
    db.seed(
        f"{workspace}/$policies/access/{doc_id}",
        {
            "principal": principal,
            "role": role,
            "pattern": pattern or f"{workspace}.*",
        },
    )
    return db


@pytest.fixture
def db():
    return FakeFirestore()


# --------------------------------------------------------------------------
# Role boundaries: which roles can READ at all
# --------------------------------------------------------------------------


@pytest.mark.parametrize("role", ["reader", "writer", "owner"])
def test_every_grantable_role_can_see_the_workspace(db, role):
    """READ is the bottom tier -- `ACTION_ROLES["READ"]` is all three roles.

    Asserted per-role rather than once for `reader`, because the failure this
    guards is the opposite of a leak: gating a read on `owner` (or on
    "administers the whole workspace") refuses every reader the workspace has,
    which is how this function came to exist in the first place.
    """
    seed_grant(db, "ichnos", "ginny", role)
    assert access.can_read_workspace(db, "ichnos", "ginny") is True


def test_an_identity_with_no_grant_cannot_see_the_workspace(db):
    seed_grant(db, "ichnos", "ginny", "owner")
    assert access.can_read_workspace(db, "ichnos", "mallory") is False


def test_a_workspace_with_no_policies_at_all_is_invisible(db):
    assert access.can_read_workspace(db, "ichnos", "ginny") is False


# --------------------------------------------------------------------------
# THE scoping property -- a grant must not leak sideways
# --------------------------------------------------------------------------


def test_a_grant_on_one_workspace_does_not_confer_access_to_another(db):
    """permissions-test-plan's `test_scratch_grant_not_leaked`, at workspace
    level: ginny owns `ichnos` outright and must still be unable to see
    `landing`.

    This is the single most important assertion in this file. Policies are
    stored per-workspace (`{workspace}/$policies/access`), so the isolation
    comes from WHICH subcollection is read -- see
    `test_the_policy_list_is_scoped_by_the_caller` below for why that is worth
    pinning separately.
    """
    seed_grant(db, "ichnos", "ginny", "owner")
    seed_grant(db, "landing", "xb500", "owner")

    assert access.can_read_workspace(db, "ichnos", "ginny") is True
    assert access.can_read_workspace(db, "landing", "ginny") is False


def test_a_foreign_policy_confers_nothing_even_handed_over_directly(db):
    """`read_capable` now asks `opteryx_access.workspace_roles`, which counts a
    grant only when its pattern names THIS workspace.

    It used to match on principal and role alone and never compare the
    policy's pattern to `name` - safe only because every caller fed it
    `policies_for(db, name)`, and this test pinned that a foreign policy handed
    over directly was a yes. The library closes that by construction, so the
    isolation no longer rests on which subcollection a caller happened to read.
    """
    from opteryx_access import Policy

    foreign = Policy(
        principal="ginny",
        role="reader",
        pattern="somewhere_else.*",
        policy_id="p1",
        workspace="somewhere_else",
    )

    assert access.read_capable([foreign], "ichnos", "ginny") is False
    assert access.read_capable([foreign], "somewhere_else", "ginny") is True

    # Reached the supported way, through the store, it is False too: nothing
    # is stored under `ichnos`.
    assert access.can_read_workspace(db, "ichnos", "ginny") is False


def test_a_grant_pointing_at_a_collection_still_reveals_the_workspace(db):
    """"An issued grant qualifies wherever in the workspace it points: a reader
    granted `ws.coll.*` sees `ws`" -- `read_capable`'s docstring.

    The inverse of the leak test, and the reason the leak test has to be
    workspace-to-workspace rather than pattern-based: within a workspace, a
    narrow grant is deliberately enough to see the workspace exists.
    """
    seed_grant(db, "ichnos", "ginny", "reader", pattern="ichnos.permtest.*")
    assert access.can_read_workspace(db, "ichnos", "ginny") is True


# --------------------------------------------------------------------------
# Principal matching
# --------------------------------------------------------------------------


def test_principals_match_case_insensitively(db):
    """The engine casefolds both sides (`opteryx_access.patterns.normalize`).
    A control plane that matched case-sensitively would hide a workspace from
    the person the grant was written for."""
    seed_grant(db, "ichnos", "GINNY", "reader")
    assert access.can_read_workspace(db, "ichnos", "ginny") is True


def test_a_wildcard_principal_grant_reveals_the_workspace_to_everyone(db):
    """"A wildcard-principal grant counts, because a human's token carries
    wildcard grants and the tree shows them the workspace."

    Deliberately wider than the administration checks, where
    `can_administer_pattern` refuses to treat `*` as an administrator. The two
    answers differ on purpose and this records that they do.
    """
    seed_grant(db, "ichnos", "*", "reader", pattern="ichnos.shared")
    assert access.can_read_workspace(db, "ichnos", "anyone-at-all") is True


def test_a_wildcard_principal_is_still_not_an_administrator(db):
    """The companion to the test above: `*` reveals, but never administers.
    One `*`-principal owner grant must not make every authenticated user an
    administrator of the workspace."""
    seed_grant(db, "ichnos", "*", "owner", pattern="ichnos.shared")
    assert access._check_pattern_access(db, "ichnos", "mallory", "ichnos.*") is False


# --------------------------------------------------------------------------
# Reserved workspaces -- access decided outside policy documents
# --------------------------------------------------------------------------


def test_reserved_workspaces_never_consult_stored_policies(db):
    """`samples` and `personal` have an empty `$policies/access` BY
    CONSTRUCTION -- `validate_pattern` refuses to write one.

    So `policies_for` short-circuits them to `[]` rather than reading. Planting
    a policy under one of them (which the validators prevent, but a direct
    Firestore write would not) must therefore confer nothing: their real
    permissions are the hardcoded implicit grants.
    """
    seed_grant(db, "samples", "mallory", "owner")
    seed_grant(db, "personal", "mallory", "owner")

    assert access.policies_for(db, "samples") == []
    assert access.policies_for(db, "personal") == []


def test_public_policies_are_read(db):
    """`public` is an ordinary workspace (opteryx-access 0.2.24 removed its
    implicit grants): its issued policies -- `anonymous` reader, which
    publishes its fieldnotes -- must be read."""
    seed_grant(db, "public", "anonymous", "reader")

    assert [p.principal for p in access.policies_for(db, "public")] == ["anonymous"]


def test_public_is_readable_through_the_anonymous_policy_and_only_through_it(db):
    """`public` holds no implicit grant: a signed-in principal with no grants of
    their own reads it through the `anonymous` reader policy every token carries,
    and reads nothing in it without one."""
    assert access.can_read_workspace(db, "public", "a-stranger") is False
    seed_grant(db, "public", "anonymous", "reader")
    assert access.can_read_workspace(db, "public", "a-stranger") is True


def test_personal_is_visible_to_every_authenticated_identity(db):
    """Every identity holds implicit owner on `personal.<identity>.*`, matched
    on the pattern's FIRST SEGMENT -- which is what makes `personal` resolvable
    at all, since nobody ever holds `personal.*`."""
    assert access.can_read_workspace(db, "personal", "ginny") is True


def test_an_unauthenticated_identity_is_answered_by_the_library(db):
    """With no identity there is no `personal.<identity>.*` grant, so
    `personal` answers no. What an anonymous session reads elsewhere is
    opteryx-access's to say: `demo` (the one workspace readable without
    signing in), `public` only for the library's transitional anonymous
    collections, and never `samples`. Asserted against the library rather
    than as literals, so this follows it when the transitional grants go."""
    from opteryx_access import implicitly_readable_workspaces

    anonymous = implicitly_readable_workspaces(None)
    assert access.read_capable([], "personal", None) is False
    assert access.read_capable([], "demo", None) is True
    assert access.read_capable([], "samples", None) is False
    assert access.read_capable([], "public", None) is ("public" in anonymous)


@pytest.mark.parametrize("workspace", ["samples", "demo"])
def test_every_signed_in_identity_sees_the_shared_reserved_workspaces(db, workspace):
    """`samples` is readable by every signed-in identity and `demo` by everyone,
    through implicit grants and with no policy. (`public` is not one: it is read
    through an issued policy, see above.)"""
    assert access.can_read_workspace(db, workspace, "a-stranger") is True


def test_a_planted_policy_on_a_reserved_workspace_confers_nothing(db):
    """`read_capable` hands no stored policy to the library for a reserved
    workspace, matching `can_perform_action`'s rule that one is decided by
    implicit grants alone (`workspace_roles` does not apply that cap itself).
    A wildcard-principal reader policy planted under `samples` would otherwise
    open it to an anonymous session, which the library does not."""
    from opteryx_access import Policy

    planted = Policy(principal="*", role="reader", pattern="samples.*")
    assert access.read_capable([planted], "samples", None) is False


# --------------------------------------------------------------------------
# Failing closed
# --------------------------------------------------------------------------


def test_an_unreadable_policy_store_denies_rather_than_permits(db, monkeypatch):
    """"Failing closed here is what makes every caller fail closed" --
    `policies_for`'s docstring.

    A Firestore outage must not turn into "this workspace has no policies, so
    nothing objects". It must turn into "we cannot say, so no".
    """

    def _boom(_db, _workspace):
        raise RuntimeError("firestore unavailable")

    monkeypatch.setattr(access, "_workspace_policies", _boom)

    assert access.policies_for(db, "ichnos") == []
    assert access.can_read_workspace(db, "ichnos", "ginny") is False


def test_an_unreadable_policy_store_denies_administration_too(db, monkeypatch):
    def _boom(_db, _workspace):
        raise RuntimeError("firestore unavailable")

    monkeypatch.setattr(access, "_workspace_policies", _boom)

    assert access._check_workspace_access(db, "ichnos", "ginny") is False
    assert access._check_pattern_access(db, "ichnos", "ginny", "ichnos.*") is False


def test_an_empty_pattern_is_never_administrable(db):
    """`_check_pattern_access` refuses a falsy pattern before consulting the
    library, so a caller that computed an empty pattern cannot accidentally ask
    a question that something answers yes to."""
    seed_grant(db, "ichnos", "ginny", "owner")
    assert access._check_pattern_access(db, "ichnos", "ginny", "") is False


# --------------------------------------------------------------------------
# Cross-library contract
# --------------------------------------------------------------------------


def test_the_grantable_roles_match_the_library_the_engine_enforces():
    """`app/models/policy.py`'s docstring: "the list must match
    `opteryx_access.roles.ROLES` -- the library the engine actually enforces".

    The failure this prevents is the `admin` bug recorded in that docstring: a
    role this service treated as owner-equivalent for administering policy
    while `ACTION_ROLES` had no entry for it, so the grant conferred nothing at
    the data plane. One grant, two answers, depending which surface asked.
    """
    from opteryx_access import ROLES as ENGINE_ROLES

    assert tuple(CONTROL_ROLES) == tuple(ENGINE_ROLES)


def test_read_is_the_only_action_every_role_holds():
    """The tier line from permissions-test-plan's capability matrix: READ is
    universal, mutation is writer-and-up, and destruction is owner-only.

    Encoded against the library because that is what both this service's grants
    and the engine's enforcement resolve through; if this table moves, the
    workspace-visibility gate above moves with it.
    """
    from opteryx_access import ACTION_ROLES

    assert ACTION_ROLES["READ"] == {"reader", "writer", "owner"}
    for action in ("WRITE", "CREATE", "UPDATE", "DELETE"):
        assert ACTION_ROLES[action] == {"writer", "owner"}, action
    for action in ("DROP", "ALTER", "MANIFEST", "GRANT", "REVOKE"):
        assert ACTION_ROLES[action] == {"owner"}, action

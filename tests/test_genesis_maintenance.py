"""A new workspace on Opteryx storage starts with automatic maintenance on.

docs.opteryx.app says it is on by default, and nothing turned it on: genesis
wrote only the members' grants. The setting is itself a policy (see
opteryx-access `set_workspace_maintenance`), so genesis writes it too.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from opteryx_access.capability import PermissionsCapability

from app.models.policy import GenesisGrant
from app.models.policy import GenesisGrantRequest
from app.routes.v1 import access
from app.routes.v1 import workspaces
from app.routes.v1.workspaces import WorkspaceMemberGrant
from tests.fakes import FakeFirestore

WS = "ws1"


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.delenv("COMPACTION_IDENTITY", raising=False)
    monkeypatch.setattr(access, "_get_firestore_client", lambda database=None: fake)
    # federator has no user record here: genesis must not look it up.
    monkeypatch.setattr(
        access, "_lookup_user_record", lambda name: {"status": "active"} if name == "ann" else None
    )
    return fake


def _genesis(**kwargs):
    return access.create_genesis_policies(
        workspace=WS,
        request=GenesisGrantRequest(grants=[GenesisGrant(identity="ann", role="owner")]),
        claims={"sub": "ann"},
        age_gate_exempt=True,
        **kwargs,
    )


def _policies(db):
    prefix = f"{WS}/$policies/access/"
    return sorted(
        (d["principal"], d["role"], d["pattern"]) for p, d in db._store.items() if p.startswith(prefix)
    )


def test_maintenance_is_written_beside_the_owner(db):
    _genesis(maintenance=True)
    assert _policies(db) == [("ann", "owner", "ws1.*"), ("federator", "writer", "ws1.*")]


def test_without_maintenance_only_the_members_are_granted(db):
    _genesis()
    assert _policies(db) == [("ann", "owner", "ws1.*")]


def test_the_platform_identity_follows_its_environment_variable(db, monkeypatch):
    monkeypatch.setenv("COMPACTION_IDENTITY", "compactor")
    _genesis(maintenance=True)
    assert ("compactor", "writer", "ws1.*") in _policies(db)


def test_the_engine_reads_what_genesis_wrote_as_maintenance_on(db):
    """The setting is matched on principal, role and pattern. If either side
    drifts, a workspace would show OFF, and turning it ON would add a second row."""
    _genesis(maintenance=True)
    rows = [SimpleNamespace(principal=p, role=r, pattern=t) for p, r, t in _policies(db)]
    store = SimpleNamespace(
        list_policies_for_principal=lambda ws, who: [r for r in rows if r.principal == who]
    )
    reader = PermissionsCapability.__new__(PermissionsCapability)
    reader._store = store
    assert reader.workspace_maintenance(None, WS) is True


def test_a_failed_write_leaves_no_policy_so_a_retry_can_finish(db):
    """Any existing policy makes the retry a 409, which create_workspace takes
    as already done."""
    with patch("tests.fakes.FakeWriteBatch.commit", side_effect=RuntimeError("firestore down")):
        with pytest.raises(HTTPException) as failed:
            _genesis(maintenance=True)
    assert failed.value.status_code == 504
    assert _policies(db) == []

    _genesis(maintenance=True)
    assert len(_policies(db)) == 2


@pytest.mark.parametrize("passed", [True, False])
def test_bootstrap_passes_the_setting_through(passed):
    with patch.object(workspaces, "create_genesis_policies") as genesis:
        workspaces._bootstrap_genesis_policies(
            WS, [WorkspaceMemberGrant(identity="ann", role="owner")], {"sub": "ann"}, maintenance=passed
        )
    assert genesis.call_args.kwargs["maintenance"] is passed

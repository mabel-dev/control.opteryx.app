"""scripts/put_xb500_on_house_account.py.

What these pin: a dry run writes nothing; --apply writes an active
service_account row on the house account; a row already there is left alone;
a membership elsewhere stops the script unless --move, which swaps it.
"""

import importlib.util
import os

from tests.fakes import FakeFirestore

_SPEC = importlib.util.spec_from_file_location(
    "put_xb500_on_house_account",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "put_xb500_on_house_account.py"),
)
script = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(script)

HOUSE_ROW = "billing_accounts/opteryx/members/xb500"


def _db(**members):
    db = FakeFirestore()
    db.seed("billing_accounts/opteryx", {"plan": "house"})
    for path, row in members.items():
        db.seed(path, row)
    return db


def _row(db, path):
    snap = db.collection(path.rsplit("/", 1)[0]).document(path.rsplit("/", 1)[1]).get()
    return snap.to_dict() if snap.exists else None


def test_dry_run_writes_nothing():
    db = _db()
    assert script.put_on_house(db, "xb500", apply=False, move=False) == 0
    assert _row(db, HOUSE_ROW) is None


def test_apply_writes_an_active_service_account_row():
    db = _db()
    assert script.put_on_house(db, "xb500", apply=True, move=False) == 0
    row = _row(db, HOUSE_ROW)
    assert row["identity"] == "xb500"
    assert row["role"] == "service_account"
    assert row["status"] == "active"


def test_already_on_house_is_left_alone():
    existing = {"identity": "xb500", "role": "service_account", "status": "active", "marker": 1}
    db = _db(**{HOUSE_ROW: existing})
    assert script.put_on_house(db, "xb500", apply=True, move=False) == 0
    assert _row(db, HOUSE_ROW)["marker"] == 1


def test_membership_elsewhere_stops_without_move():
    other = "billing_accounts/acct1/members/xb500"
    db = _db(**{other: {"identity": "xb500", "role": "member", "status": "active"}})
    assert script.put_on_house(db, "xb500", apply=True, move=False) == 1
    assert _row(db, HOUSE_ROW) is None
    assert _row(db, other) is not None


def test_move_swaps_the_membership():
    other = "billing_accounts/acct1/members/xb500"
    db = _db(**{other: {"identity": "xb500", "role": "member", "status": "active"}})
    assert script.put_on_house(db, "xb500", apply=True, move=True) == 0
    assert _row(db, other) is None
    assert _row(db, HOUSE_ROW)["role"] == "service_account"


def test_refuses_when_house_account_is_not_on_the_house_plan():
    db = FakeFirestore()
    db.seed("billing_accounts/opteryx", {"plan": "payg"})
    assert script.put_on_house(db, "xb500", apply=True, move=False) == 1
    assert _row(db, HOUSE_ROW) is None

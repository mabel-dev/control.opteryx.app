"""scripts/move_notebooks_to_fieldnotes.py (opteryx.app#573).

What these pin: a dry run writes nothing; --write copies every item field for
field; a `$fieldnotes` item someone saved since is never overwritten; and
--delete-old removes only old items whose copy matches.
"""

import importlib.util
import os

from tests.fakes import FakeFirestore

_SPEC = importlib.util.spec_from_file_location(
    "move_notebooks_to_fieldnotes",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "move_notebooks_to_fieldnotes.py"),
)
script = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(script)

ITEM = {
    "definition": '{"cells":[{"id":"q","type":"query","dataset":"security/epss"}]}',
    "title": "CVE",
    "updated_by": "olive",
}
COPIED = {**ITEM, "reads": ["security.epss"]}


class Catalogs(FakeFirestore):
    """The fake, plus the root-collection walk the script does."""

    def __init__(self, workspaces):
        super().__init__()
        self._workspaces = workspaces

    def collections(self):
        return [self.collection(name) for name in self._workspaces]


def _item(db, ws, doc, name):
    return db.collection(ws).document(doc).collection("items").document(name).get()


def _db():
    db = Catalogs(["demo", "erp"])
    db.seed("demo/$notebooks/items/cve", ITEM)
    db.seed("erp/$notebooks/items/sales", ITEM)
    return db


def test_a_dry_run_writes_nothing():
    db = _db()
    assert script.move(db, None, write=False, delete_old=False) == 0
    assert not _item(db, "demo", "$fieldnotes", "cve").exists


def test_write_copies_every_item_field_for_field_adds_reads_and_keeps_the_old_one():
    db = _db()
    assert script.move(db, None, write=True, delete_old=False) == 0
    for ws, name in (("demo", "cve"), ("erp", "sales")):
        assert _item(db, ws, "$fieldnotes", name).to_dict() == COPIED
        assert _item(db, ws, "$notebooks", name).exists


def test_only_limits_the_move():
    db = _db()
    script.move(db, {"erp"}, write=True, delete_old=False)
    assert not _item(db, "demo", "$fieldnotes", "cve").exists
    assert _item(db, "erp", "$fieldnotes", "sales").exists


def test_a_newer_fieldnote_is_never_overwritten_and_is_reported():
    db = _db()
    db.seed("demo/$fieldnotes/items/cve", {**COPIED, "title": "saved since"})
    assert script.move(db, None, write=True, delete_old=True) == 1
    assert _item(db, "demo", "$fieldnotes", "cve").to_dict()["title"] == "saved since"
    assert _item(db, "demo", "$notebooks", "cve").exists


def test_delete_old_removes_only_matching_copies():
    db = _db()
    script.move(db, None, write=True, delete_old=False)
    db.seed("erp/$notebooks/items/draft", ITEM)
    script.move(db, None, write=True, delete_old=True)
    assert not _item(db, "demo", "$notebooks", "cve").exists
    assert not _item(db, "erp", "$notebooks", "sales").exists
    # copied on this pass, so deleted on the next one, not this
    assert _item(db, "erp", "$notebooks", "draft").exists
    assert _item(db, "erp", "$fieldnotes", "draft").exists

"""Copy every workspace's notebooks into its `$fieldnotes` document.

"Notebooks" became "fieldnotes" (mabel-dev/opteryx.app#573), storage
included: `catalogs:{ws}/$notebooks/items/{name}` moves to
`catalogs:{ws}/$fieldnotes/items/{name}`, which is the only path
app/routes/v1/fieldnotes.py and odata's service document read. Run this
BEFORE that code deploys, or every fieldnote disappears until it is run.

Each item is copied field for field (definition, title, description and the
created/updated stamps) so nothing about who wrote it is lost, plus `reads`
- the datasets its query cells name - which saves through the new path
record and the old ones never had. An item that
already exists under `$fieldnotes` with the same fields is skipped; one that
exists with DIFFERENT fields is reported and left alone - someone saved
through the new path after the copy, and that save wins.

`--delete-old` then deletes each `$notebooks` item whose `$fieldnotes` copy
matches it exactly, and the `$notebooks` document itself once it has no
items left. Run it as a second pass, after the new code is live.

Usage:
    python scripts/move_notebooks_to_fieldnotes.py              # dry run
    python scripts/move_notebooks_to_fieldnotes.py --write
    python scripts/move_notebooks_to_fieldnotes.py --write --delete-old
    python scripts/move_notebooks_to_fieldnotes.py --only demo,opteryx --write

Writes nothing without `--write`.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.core import _get_firestore_client
from app.routes.v1.fieldnotes import reads_of
from app.workspaces import _catalog_database

OLD_DOC = "$notebooks"
NEW_DOC = "$fieldnotes"
ITEMS = "items"


def move(catalogs_db, only: set[str] | None, write: bool, delete_old: bool) -> int:
    copied = same = conflicts = deleted = 0
    for coll in catalogs_db.collections():
        workspace = coll.id
        if only and workspace not in only:
            continue
        old_items = coll.document(OLD_DOC).collection(ITEMS)
        new_items = coll.document(NEW_DOC).collection(ITEMS)
        for snap in old_items.stream():
            fields = snap.to_dict()
            fields["reads"] = reads_of(json.loads(fields["definition"]))
            target = new_items.document(snap.id)
            existing = target.get()
            if not existing.exists:
                print(f"  {'COPY' if write else 'WOULD COPY'} {workspace}/{snap.id}")
                if write:
                    target.set(fields)
                copied += 1
                continue
            if existing.to_dict() != fields:
                print(f"  CONFLICT {workspace}/{snap.id}: $fieldnotes already differs; left alone")
                conflicts += 1
                continue
            same += 1
            if delete_old:
                print(f"  {'DELETE' if write else 'WOULD DELETE'} old {workspace}/{snap.id}")
                if write:
                    snap.reference.delete()
                deleted += 1
        if delete_old and write and not any(True for _ in old_items.limit(1).stream()):
            coll.document(OLD_DOC).delete()

    print(
        f"\n{copied} {'copied' if write else 'to copy'}, {same} already copied, "
        f"{conflicts} conflict(s), {deleted} old item(s) {'deleted' if write else 'to delete'}"
    )
    return 1 if conflicts else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="make the changes (default: dry run)")
    parser.add_argument(
        "--delete-old",
        action="store_true",
        help="also delete $notebooks items whose $fieldnotes copy matches",
    )
    parser.add_argument("--only", help="comma-separated workspace names to limit the move to")
    args = parser.parse_args()

    only = {n.strip() for n in args.only.split(",") if n.strip()} if args.only else None
    catalogs_db = _get_firestore_client(_catalog_database())
    print(f"moving $notebooks to $fieldnotes{'' if args.write else ' (dry run)'}\n")
    return move(catalogs_db, only, args.write, args.delete_old)


if __name__ == "__main__":
    sys.exit(main())

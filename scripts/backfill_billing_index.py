"""Write the billing index for every workspace that has a billing account.

`$properties['billing-account-id']` on each workspace namespace is the truth
about who pays. `{name}/$billing/billing-account/current` is the copy a
collection-group query can reach, and it is what the account listing, the
account-deactivation guard and xb500's storage-billing attribution read (see
docs/design/workspace-billing-on-the-namespace.md). Workspaces created before
that index existed have the truth and not the copy; this writes the copy.

It walks every root collection in the catalogs database - option A in the
design, the O(fleet) enumeration that is right for a one-off script and wrong
for a request path - and for each `$properties` carrying a billing account
writes the index document, skipping ones already correct. Idempotent.

It also REPORTS the two ways the old record and the namespaces disagree,
because this is the one place they all surface at once and each is a decision
rather than a bug to auto-resolve:

  NAMESPACE, NO RECORD   a workspace made outside PUT /v1/workspaces (bound by
                         hand, or older than billing). If `$properties` names
                         an account it is indexed like any other. If it names
                         none it is UNBILLED - a legitimate state; it is left
                         alone and listed so someone can decide whether it
                         should bill to anyone.
  RECORD, NO NAMESPACE   a workspace DROP WORKSPACE removed; the old record
                         outlived it because nothing deleted that. Listed so
                         the record can be removed when `workspaces/{name}`
                         is retired (design doc, step 6). Nothing is written
                         for these: there is no namespace to index.
  RECORD DISAGREES       `$properties` names a different account from the old
                         record. The namespace wins - it is the claim on the
                         name - and the index follows it, but the disagreement
                         is printed because someone is being billed by one
                         source and listed by another today.

Usage:
    python scripts/backfill_billing_index.py --dry-run
    python scripts/backfill_billing_index.py
    python scripts/backfill_billing_index.py --only erp,ops

Dry run by default writes nothing and prints exactly what it would do.
"""

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from opteryx_catalog.billing_index import (
    read_billing_account,
    write_billing_index,
)

from app.core import _get_firestore_client
from app.workspaces import (
    BILLING_ACCOUNT_PROPERTY,
    CATALOG_RESERVED_MARKER,
    PROPERTIES_DOC,
    WORKSPACES_COLLECTION,
    _catalog_database,
)


def namespaces(catalogs_db) -> dict[str, dict]:
    """`{workspace: $properties}` for every root collection that has one.

    A root collection with no `$properties` is not a workspace as far as the
    catalog is concerned (construction gates on it) and is skipped: indexing
    it would list, under an account, a name the engine refuses to open.
    """
    out: dict[str, dict] = {}
    for coll in catalogs_db.collections():
        snap = coll.document(PROPERTIES_DOC).get()
        if snap.exists:
            out[coll.id] = snap.to_dict() or {}
    return out


def old_records(default_db) -> dict[str, str | None]:
    """`{workspace: billing_account}` from the record this index replaces."""
    return {
        doc.id: (doc.to_dict() or {}).get("billing_account")
        for doc in default_db.collection(WORKSPACES_COLLECTION).stream()
    }


def backfill(catalogs_db, default_db, only: set[str] | None, dry_run: bool) -> int:
    props_by_name = namespaces(catalogs_db)
    records = old_records(default_db)
    now_ms = int(time.time() * 1000)

    written = skipped = 0
    unbilled: list[str] = []
    disagree: list[tuple[str, str, str | None]] = []

    for name in sorted(props_by_name):
        if only and name not in only:
            continue
        props = props_by_name[name]
        if props.get(CATALOG_RESERVED_MARKER):
            continue  # a held name, not a workspace; it bills to nobody by design
        account = props.get(BILLING_ACCOUNT_PROPERTY)
        if not account:
            unbilled.append(name)
            continue
        if name in records and records[name] != account:
            disagree.append((name, account, records[name]))
        if read_billing_account(catalogs_db, name) == account:
            skipped += 1
            continue
        print(f"  {'WOULD INDEX' if dry_run else 'INDEXED'} {name} -> {account}")
        if not dry_run:
            write_billing_index(catalogs_db, name, account, now_ms=now_ms)
        written += 1

    orphan_records = sorted(n for n in records if n not in props_by_name)

    print(
        f"\n{written} {'to write' if dry_run else 'written'}, {skipped} already correct, "
        f"{len(unbilled)} unbilled, {len(orphan_records)} record(s) with no namespace, "
        f"{len(disagree)} disagreement(s)"
    )
    if unbilled:
        print("\nNAMESPACE, NO ACCOUNT (left unbilled; decide whether each should bill to anyone):")
        for name in unbilled:
            print(f"  {name}{'  [no old record either]' if name not in records else ''}")
    if orphan_records:
        print("\nRECORD, NO NAMESPACE (dropped workspaces; remove with the record, step 6):")
        for name in orphan_records:
            print(f"  {name} -> {records[name]}")
    if disagree:
        print("\nRECORD DISAGREES (namespace wins; someone is billed by one and listed by the other):")
        for name, from_props, from_record in disagree:
            print(f"  {name}: $properties says {from_props!r}, old record says {from_record!r}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print what would be written; write nothing")
    parser.add_argument("--only", help="comma-separated workspace names to limit the backfill to")
    args = parser.parse_args()

    only = {n.strip() for n in args.only.split(",") if n.strip()} if args.only else None
    catalogs_db = _get_firestore_client(_catalog_database())
    default_db = _get_firestore_client()
    print(f"backfilling the billing index{' (dry run)' if args.dry_run else ''}\n")
    return backfill(catalogs_db, default_db, only, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())

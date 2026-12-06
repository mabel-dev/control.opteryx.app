"""Put `xb500` on the house account, so its usage is never charged to anyone.

Who pays for an identity's queries is decided by its billing membership:
authenticate.opteryx stamps `billing_account` into the token from the one
active `billing_accounts/{id}/members/{identity}` row it finds. An identity
with no row gets `billing_account: null` and the FREE plan - capped, so the
fleet's own maintenance agent could be stopped by a free-tier limit. On the
house account (`opteryx`, `plan: "house"`) it is uncapped, and xb500's own
`issue_invoices` excludes the house account by name, so nothing is ever billed.

Usage events are still written for house usage - every plan is metered so it
stays visible (see app/billing_accounts.py) - it is just never charged.

The row is a `service_account` member, not a person: it can never be promoted
to billing_admin, `_require_active_member` refuses it read access to invoices
and members, and `remove_member` will not let it detach itself - taking it off
goes through `/v1/accounts/opteryx/service-accounts/xb500`, as a human action.

Membership is exclusive. If xb500 is already a member of another account the
script stops and says which; `--move` deletes that row and writes the house
one in a single batch. A row already on the house account is left alone.

Usage:
    python scripts/put_xb500_on_house_account.py --dry-run
    python scripts/put_xb500_on_house_account.py --apply [--move]
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.billing_accounts import HOUSE_ACCOUNT_ID
from app.billing_accounts import PLAN_HOUSE
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import new_service_account_member_doc
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config

IDENTITY = "xb500"
OPERATOR = "house"


def put_on_house(db, identity: str, apply: bool, move: bool) -> int:
    house = _account_ref(db, HOUSE_ACCOUNT_ID).get()
    if not house.exists or (house.to_dict() or {}).get("plan") != PLAN_HOUSE:
        print(f"  STOP  billing_accounts/{HOUSE_ACCOUNT_ID} is missing or not on plan 'house'")
        return 1

    elsewhere = []
    # Filtered on status in the query, not after it: (identity, status) is the
    # composite index that exists (`members_identity_status`); identity alone
    # has no collection-group index and the query is refused.
    query = (
        db.collection_group("members")
        .where("identity", "==", identity)
        .where("status", "in", ["pending", "active"])
    )
    for snap in query.stream():
        row = snap.to_dict() or {}
        account_id = snap.reference.parent.parent.id
        if account_id == HOUSE_ACCOUNT_ID and row.get("status") == "active":
            print(f"  SKIP  {identity} is already an active member of {HOUSE_ACCOUNT_ID} "
                  f"(role={row.get('role')!r})")
            return 0
        elsewhere.append((snap.reference, account_id, row))

    if elsewhere and not move:
        for _, account_id, row in elsewhere:
            print(f"  STOP  {identity} is a {row.get('status')} {row.get('role')!r} "
                  f"member of {account_id}; re-run with --move to take it off")
        return 1

    batch = db.batch()
    for ref, account_id, _ in elsewhere:
        print(f"  {'DELETE' if apply else 'WOULD DELETE'} {ref.path} ({account_id})")
        batch.delete(ref)
    doc = new_service_account_member_doc(identity, created_by=OPERATOR)
    target = _member_ref(db, HOUSE_ACCOUNT_ID, identity)
    print(f"  {'WRITE' if apply else 'WOULD WRITE'} billing_accounts/{HOUSE_ACCOUNT_ID}"
          f"/members/{identity} role={doc['role']} status={doc['status']}")
    batch.set(target, doc)
    if apply:
        batch.commit()
        print("\nDone. xb500's next token carries billing_account=opteryx.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="write the membership")
    parser.add_argument("--dry-run", action="store_true", help="report only")
    parser.add_argument("--move", action="store_true",
                        help="take xb500 off any other account it belongs to")
    args = parser.parse_args()
    if args.apply == args.dry_run:
        parser.error("pass exactly one of --dry-run or --apply")

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    return put_on_house(db, IDENTITY, apply=args.apply, move=args.move)


if __name__ == "__main__":
    raise SystemExit(main())

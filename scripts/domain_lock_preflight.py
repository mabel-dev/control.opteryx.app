"""Before turning the domain lock on (DOM-7, migration M4): who will it touch?

docs/design/domain-locking.md §12 asks for the verified claims in production to
be counted before M4 deploys - that number is the change's blast radius, and it
is not visible from the repository. This counts it, and the three other things
that decide whether the deploy is a non-event:

  ENFORCING CLAIMS   every claim in `verified` or `at_risk`, with its account.
  NOT REGISTERED     an enforcing claim with no `verified_domains` entry naming
                     its account. The lock reads only the registry, so such a
                     domain is NOT locked: run the M2 backfill
                     (scripts/backfill_domain_claims.py) first. Exits 1.
  PENDING, WILL FAIL a pending invite whose accept the lock would now refuse
                     (the invitee's domain is locked to another account).
  NO EMAIL           a person holding a member row (active or pending) with
                     no email recorded in `clients/{id}/identities`. The lock
                     refuses them at every write it guards (`email_unusable`):
                     they could not accept an invite, create an account after
                     leaving, or be a genesis grantee outside their own account.
                     `clients` itself is NOT scanned: most of its documents are
                     reserved names (only `status`) and machine clients, which
                     have no email by design and are not people.
  LOCKED ELSEWHERE   active members whose domain is locked to a DIFFERENT
                     account. Not affected by M4 - existing memberships are
                     never re-checked - but they are the people DOM-10's
                     affected-users screen exists for.

Read-only: writes nothing, ever. Accounts live in the CLIENTS database; a local
run with no config falls back to `(default)`, which holds a stale copy, so the
database is an argument defaulting to `clients` and is printed first.

Usage:
    python scripts/domain_lock_preflight.py
    python scripts/domain_lock_preflight.py --database clients

Exits 1 if any enforcing claim is not registered (M4 must not deploy yet),
otherwise 0.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.billing_accounts import MEMBERS_SUBCOLLECTION
from app.billing_accounts import member_is_person
from app.core import _get_firestore_client
from app.domain_claims import ENFORCING_STATUSES
from app.domain_claims import VERIFIED_DOMAINS_COLLECTION
from app.domain_claims import DomainDenialReason
from app.domain_claims import check_assignment
from app.domain_claims import claim_status
from app.domain_claims import identity_emails
from app.idp_policy import DOMAINS_SUBCOLLECTION

DEFAULT_DATABASE = "clients"


def survey(db) -> dict:
    """Everything the report prints, as data, so it can be tested."""
    enforcing, unregistered = [], []
    for snap in db.collection_group(DOMAINS_SUBCOLLECTION).stream():
        data = snap.to_dict() or {}
        if claim_status(data) not in ENFORCING_STATUSES:
            continue
        account_id = snap.reference.parent.parent.id
        enforcing.append((snap.id, account_id, claim_status(data)))
        held = db.collection(VERIFIED_DOMAINS_COLLECTION).document(snap.id).get()
        if not held.exists or (held.to_dict() or {}).get("account_id") != account_id:
            unregistered.append((snap.id, account_id))

    pending_fail, locked_elsewhere, people = [], [], set()
    for snap in db.collection_group(MEMBERS_SUBCOLLECTION).stream():
        data = snap.to_dict() or {}
        if not member_is_person(data):
            continue
        identity = data.get("identity") or snap.id
        account_id = snap.reference.parent.parent.id
        people.add(identity)
        if data.get("status") not in ("pending", "active"):
            continue
        decision = check_assignment(
            db, identity_emails(db, identity), account_id, existing_member=data
        )
        if decision.allowed or decision.reason == DomainDenialReason.EMAIL_UNUSABLE:
            continue  # no-email people are counted below, once each
        if data.get("status") == "pending":
            pending_fail.append((identity, account_id, decision.reason))
        else:
            locked_elsewhere.append((identity, account_id, decision.reason))

    no_email = sorted(p for p in people if not identity_emails(db, p))

    return {
        "enforcing": sorted(enforcing),
        "unregistered": sorted(unregistered),
        "pending_fail": sorted(pending_fail),
        "no_email": no_email,
        "locked_elsewhere": sorted(locked_elsewhere),
        "people": len(people),
    }


def report(result: dict) -> int:
    def section(title, rows):
        print(f"{title}: {len(rows)}")
        for row in rows:
            print("   ", *row) if isinstance(row, tuple) else print("   ", row)
        print()

    section("ENFORCING CLAIMS", result["enforcing"])
    section("NOT REGISTERED", result["unregistered"])
    section("PENDING, WILL FAIL", result["pending_fail"])
    section(f"NO EMAIL (of {result['people']} people)", result["no_email"])
    section("LOCKED ELSEWHERE", result["locked_elsewhere"])
    if result["unregistered"]:
        print("NOT READY: run scripts/backfill_domain_claims.py --apply before enforcing.")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--database",
        default=DEFAULT_DATABASE,
        help=f"Firestore database holding billing_accounts (default: {DEFAULT_DATABASE})",
    )
    args = parser.parse_args()
    print(f"domain-lock preflight against database {args.database!r} (read-only)\n")
    return report(survey(_get_firestore_client(args.database)))


if __name__ == "__main__":
    sys.exit(main())

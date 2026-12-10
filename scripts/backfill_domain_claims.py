"""Bring every domain claim up to the DOM-3 shape - migration M1.

docs/design/domain-locking.md §3.1 adds `status`, the policy fields
(`auto_join`, `default_role`, `allow_subdomains`, `default_workspaces`,
`guest_allowlist`, `contact_hint`) and the re-verification and revocation
fields to `billing_accounts/{id}/domains/{domain}`. Claims made since DOM-3
are written with all of them; this fills them in on the claims made before.

For each claim it ADDS whichever fields are missing and touches nothing that
is present:

  status         from `verified` - "verified" if true, else "pending"
  everything     at its default (`app.routes.v1.domains.claim_defaults`);
  else           auto_join is FALSE, so nothing starts auto-joining because
                 this script ran

Idempotent: a second run finds nothing missing and writes nothing.

It REPORTS, and does not fix, what is a decision rather than a gap:

  STATUS DISAGREES   `status` is present and contradicts `verified`
                     (e.g. "pending" with verified true). Enforcement will
                     read `status`; someone should decide which is right.
  ID MISMATCH        the document's `domain` field is not its ID. The ID is
                     what every lookup uses.
  SEVERAL VERIFIED   one domain verified by more than one account - possible
                     under the race §4 describes. M2 (DOM-4) refuses to build
                     the registry until a human has resolved it; it is listed
                     here so it is seen early.

Claims live in the CLIENTS database. A local run with no config falls back to
`(default)`, which holds a stale copy of `billing_accounts`, so the database is
an argument defaulting to `clients` and is printed before anything is read.

Usage:
    python scripts/backfill_domain_claims.py              # dry run
    python scripts/backfill_domain_claims.py --apply
    python scripts/backfill_domain_claims.py --database clients --apply

Writes nothing without `--apply`. Exits non-zero if it found anything to
report, so a run in CI or a runbook cannot pass over a disagreement quietly.
"""

import argparse
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.core import _get_firestore_client
from app.idp_policy import DOMAINS_SUBCOLLECTION
from app.routes.v1.domains import CLAIM_STATUSES
from app.routes.v1.domains import claim_defaults

DEFAULT_DATABASE = "clients"


def missing_fields(data: dict) -> dict:
    """The fields `data` lacks, at the values the backfill would give them."""
    out = {}
    if data.get("status") not in CLAIM_STATUSES:
        # Absent, or something no reader recognises: either way `claim_status`
        # already treats it as derived from `verified`, so writing that down
        # changes no answer.
        out["status"] = "verified" if data.get("verified") else "pending"
    for field, default in claim_defaults().items():
        if field not in data:
            out[field] = default
    return out


def status_disagrees(data: dict) -> bool:
    """`status` present and contradicting `verified`.

    `at_risk` is a verified claim whose record has gone missing, so it agrees
    with `verified: true`; `revoked` stopped enforcing, so it agrees with
    either value of a boolean that predates it.
    """
    current = data.get("status")
    if current not in CLAIM_STATUSES or current == "revoked":
        return False
    return (current in ("verified", "at_risk")) != bool(data.get("verified"))


def backfill(db, apply: bool) -> int:
    written = current = 0
    disagree: list[tuple[str, str, str, bool]] = []
    mismatched: list[tuple[str, str, str]] = []
    verified_by: dict[str, list[str]] = defaultdict(list)

    for snap in db.collection_group(DOMAINS_SUBCOLLECTION).stream():
        parent = snap.reference.parent.parent
        account_id = parent.id if parent else "?"
        data = snap.to_dict() or {}

        if data.get("domain") != snap.id:
            mismatched.append((account_id, snap.id, str(data.get("domain"))))
        if status_disagrees(data):
            disagree.append((account_id, snap.id, data.get("status"), bool(data.get("verified"))))
        if data.get("verified") and data.get("status") != "revoked":
            verified_by[snap.id].append(account_id)

        missing = missing_fields(data)
        if not missing:
            current += 1
            continue
        print(
            f"  {'UPDATED' if apply else 'WOULD UPDATE'} {account_id}/{snap.id}: "
            f"{', '.join(sorted(missing))}"
        )
        if apply:
            # `update`, not `set(merge=True)`: it fails on a claim released
            # since the stream read it, rather than resurrecting it as a
            # document holding nothing but defaults.
            snap.reference.update(missing)
        written += 1

    several = {domain: accounts for domain, accounts in verified_by.items() if len(accounts) > 1}

    print(
        f"\n{written} {'updated' if apply else 'to update'}, {current} already current, "
        f"{len(disagree)} status disagreement(s), {len(mismatched)} id mismatch(es), "
        f"{len(several)} domain(s) verified more than once"
    )
    if disagree:
        print("\nSTATUS DISAGREES (enforcement reads `status`; decide which is right):")
        for account_id, domain, status_, verified in disagree:
            print(f"  {account_id}/{domain}: status={status_!r} verified={verified}")
    if mismatched:
        print("\nID MISMATCH (lookups use the document ID):")
        for account_id, doc_id, field in mismatched:
            print(f"  {account_id}/{doc_id}: domain field is {field!r}")
    if several:
        print("\nSEVERAL VERIFIED (M2 will refuse to build the registry until resolved):")
        for domain, accounts in sorted(several.items()):
            print(f"  {domain}: {', '.join(sorted(accounts))}")
    return 1 if (disagree or mismatched or several) else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--apply", action="store_true", help="write the changes; default is a dry run"
    )
    parser.add_argument(
        "--database",
        default=DEFAULT_DATABASE,
        help=f"Firestore database holding billing_accounts (default: {DEFAULT_DATABASE})",
    )
    args = parser.parse_args()

    print(
        f"backfilling domain claims in database {args.database!r}"
        f"{'' if args.apply else ' (dry run)'}\n"
    )
    return backfill(_get_firestore_client(args.database), args.apply)


if __name__ == "__main__":
    sys.exit(main())

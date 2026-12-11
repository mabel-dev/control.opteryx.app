"""Bring every domain claim up to the DOM-3 shape and build the DOM-4
registry - migrations M1 and M2.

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

Then (M2) it creates `verified_domains/{domain}` for every domain exactly
one account holds - `status` verified or at_risk - and that has no registry
document yet. Created with `create()`, so it can never overwrite one.

Idempotent: a second run finds nothing missing and writes nothing.

It REPORTS, and does not fix, what is a decision rather than a gap:

  STATUS DISAGREES   `status` is present and contradicts `verified`
                     (e.g. "pending" with verified true). Enforcement will
                     read `status`; someone should decide which is right.
  ID MISMATCH        the document's `domain` field is not its ID. The ID is
                     what every lookup uses.
  SEVERAL VERIFIED   one domain verified by more than one account - possible
                     under the race §4 describes. NO registry document is
                     created for it: the script must not pick a winner. A
                     human resolves it, and the next run registers the one
                     that is left.
  REGISTRY DISAGREES the registry names a different account from the one
                     claim that enforces. Left as it is.
  REGISTRY ORPHANED  a registry document with no enforcing claim behind it,
                     so it locks a domain nobody claims. Left as it is; the
                     claim's account should release or re-verify.

A claim that is reported as STATUS DISAGREES or ID MISMATCH is not registered
either: the registry is what enforcement will trust, and it should not be
built from a document someone still has to make a decision about.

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
from app.routes.v1.domains import ENFORCING_STATUSES
from app.routes.v1.domains import VERIFIED_DOMAINS_COLLECTION
from app.routes.v1.domains import claim_defaults
from app.routes.v1.domains import claim_status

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
    # domain -> [(account_id, claim data)] for every claim that enforces,
    # judged as it will read once M1's fields are in place.
    enforcing: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    # Domains with a claim nobody should register until a human has looked.
    unsettled: set[str] = set()

    for snap in db.collection_group(DOMAINS_SUBCOLLECTION).stream():
        parent = snap.reference.parent.parent
        account_id = parent.id if parent else "?"
        data = snap.to_dict() or {}
        missing = missing_fields(data)

        if data.get("domain") != snap.id:
            mismatched.append((account_id, snap.id, str(data.get("domain"))))
            unsettled.add(snap.id)
        if status_disagrees(data):
            disagree.append((account_id, snap.id, data.get("status"), bool(data.get("verified"))))
            unsettled.add(snap.id)
        if claim_status({**data, **missing}) in ENFORCING_STATUSES:
            enforcing[snap.id].append((account_id, data))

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

    # --- M2: the registry ------------------------------------------------
    registry = {
        snap.id: (snap.to_dict() or {}).get("account_id")
        for snap in db.collection(VERIFIED_DOMAINS_COLLECTION).stream()
    }
    several = {
        domain: sorted(account for account, _ in claims)
        for domain, claims in enforcing.items()
        if len(claims) > 1
    }
    registered = 0
    registry_disagrees: list[tuple[str, str, str]] = []
    for domain, claims in sorted(enforcing.items()):
        if domain in several or domain in unsettled:
            continue
        account_id, data = claims[0]
        if domain in registry:
            if registry[domain] != account_id:
                registry_disagrees.append((domain, str(registry[domain]), account_id))
            continue
        print(f"  {'REGISTERED' if apply else 'WOULD REGISTER'} {domain} -> {account_id}")
        if apply:
            db.collection(VERIFIED_DOMAINS_COLLECTION).document(domain).create(
                {"account_id": account_id, "domain": domain, "verified_at": data.get("verified_at")}
            )
        registered += 1
    orphaned = sorted(
        (domain, str(holder)) for domain, holder in registry.items() if domain not in enforcing
    )

    print(
        f"\n{written} {'updated' if apply else 'to update'}, {current} already current, "
        f"{registered} {'registered' if apply else 'to register'}; "
        f"{len(disagree)} status disagreement(s), {len(mismatched)} id mismatch(es), "
        f"{len(several)} domain(s) verified more than once, "
        f"{len(registry_disagrees)} registry disagreement(s), {len(orphaned)} orphaned"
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
        print("\nSEVERAL VERIFIED (not registered; a human must pick, the script will not):")
        for domain, accounts in sorted(several.items()):
            print(f"  {domain}: {', '.join(accounts)}")
    if registry_disagrees:
        print("\nREGISTRY DISAGREES (registry left as it is):")
        for domain, holder, claimant in registry_disagrees:
            print(f"  {domain}: registry says {holder!r}, the enforcing claim is {claimant!r}")
    if orphaned:
        print("\nREGISTRY ORPHANED (locks a domain no enforcing claim backs):")
        for domain, holder in orphaned:
            print(f"  {domain} -> {holder}")
    problems = disagree or mismatched or several or registry_disagrees or orphaned
    return 1 if problems else 0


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

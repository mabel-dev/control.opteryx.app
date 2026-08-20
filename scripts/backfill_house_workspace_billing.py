"""Give house-owned workspaces a billing record so their storage is attributable.

`public` and `benchmarks` hold platform reference data. They predate
billing.opteryx and so have no `workspaces/{name}` document, which means
`platform.billing.attribution` has nothing to map them to and their storage
resolves to a NULL payer and goes unpriced - 6,756 GB-hours a day at the time
of writing.

They are house data, so they bill to the house account. This writes only the
billing record; the workspaces already exist in the catalog and already have
policy grants, so there is no genesis call and no catalog provisioning to do.

`members` is deliberately empty. Workspace membership here governs owner-only
operations (restore after soft-delete); these are house workspaces administered
out of band, and inventing an owner would grant someone authority nobody
decided to give them.

Idempotent: a workspace that already has a document is left exactly as it is
and reported, never overwritten - a customer workspace that happened to share a
name must not be reassigned to the house account.

Usage:
    python scripts/backfill_house_workspace_billing.py --dry-run
    python scripts/backfill_house_workspace_billing.py --apply
"""

import argparse
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

for _raw in (ROOT / "opteryx-core" / ".env").read_text().splitlines():
    _line = _raw.strip()
    if _line and not _line.startswith("#") and "=" in _line:
        _k, _, _v = _line.partition("=")
        os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

from google.cloud import firestore  # noqa: E402

HOUSE_ACCOUNT = "opteryx"
WORKSPACES_COLLECTION = "workspaces"

# House-owned workspaces, confirmed 2026-08-14.
#
#   public, benchmarks  platform reference data
#   ichnos              house
#   opteryx             the house workspace itself - added 2026-08-15, see below
#   mitre               being deleted. Mapped anyway because it currently
#                       stores nothing (0 GB-hours), so the mapping changes no
#                       charge either way, and a stale row costs less than a
#                       gap someone has to re-investigate before the deletion
#                       happens. Remove this entry once the workspace is gone.
#
# `opteryx` was absent until 2026-08-15 and did not need to be. Storage used to
# write the WORKSPACE NAME into `billing_account`, and `opteryx` then resolved
# through `platform.billing.attribution`'s ACCOUNT namespace - not its workspace
# namespace - purely because the house workspace and the house account share a
# name. Once `record_storage_billing` began resolving the payer from the
# workspace's own record at emit time, that coincidence stopped covering for the
# missing document and the house workspace's own storage started emitting a NULL
# payer. Every other house workspace was already listed here and was unaffected.
#
# `mabel_data` is deliberately absent: it is an external dataset holding no
# data of ours. If it never stores bytes it never emits a storage event, so
# there is nothing to attribute; giving it a billing record would assert an
# ownership that is not ours to claim.
HOUSE_WORKSPACES = ("public", "benchmarks", "ichnos", "opteryx", "mitre")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="write the documents")
    parser.add_argument("--dry-run", action="store_true", help="report only")
    args = parser.parse_args()
    if not (args.apply or args.dry_run):
        parser.error("pass --dry-run or --apply")

    client = firestore.Client()
    written = 0

    for name in HOUSE_WORKSPACES:
        ref = client.collection(WORKSPACES_COLLECTION).document(name)
        snap = ref.get()
        if snap.exists:
            data = snap.to_dict() or {}
            print(f"  SKIP  {name} already exists "
                  f"(billing_account={data.get('billing_account')!r})")
            continue

        doc = {
            "billing_account": HOUSE_ACCOUNT,
            "members": [],
            "created_at": int(time.time() * 1000),
        }
        if args.apply:
            ref.set(doc)
            written += 1
            print(f"  WROTE {name} -> billing_account={HOUSE_ACCOUNT}")
        else:
            print(f"  WOULD WRITE {name} -> {doc}")

    if args.apply:
        print(f"\n{written} document(s) written.")
        print("Re-run export_billing_attribution, then rebuild the usage views.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

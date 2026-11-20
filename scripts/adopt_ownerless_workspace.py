"""Give an ownerless workspace an owner, by writing the policy document directly.

THE ONLY ROUTE LEFT, for a state neither sanctioned path can reach.

A workspace made outside the create flow can end up with policies but no
`owner` among them - `benchmarks` is the live example, carrying exactly one
grant (`reader` / `bastian` / `benchmarks.*`). That is enough to close both
doors at once:

  - `GRANT OWNER ON WORKSPACE <ws> TO USER <who>` is owner-gated
    (opteryx-core `planner/binder/relation.py`), and there is no owner to act
    as the grantor. Nobody can run it - this is not a permissions problem that
    a bigger token solves.
  - `POST /v1/access/workspace/{ws}/genesis` streams the access collection and
    409s if ANY policy exists, so the lone reader blocks the bootstrap.
    `opteryx_access.bootstrap_workspace` refuses the same way, and its
    docstring names this exact outcome: "a workspace born ownerless could
    never be administered by anyone, ever."

So the first owner has to be written beside the existing policies rather than
granted. That is what this does, and it is deliberately the narrowest thing
that reopens the normal paths: once an owner exists, GRANT works again and
nothing else needs this script.

WHAT IT SKIPS, AND WHY THAT IS SAFE. `grant()` applies a self-grant check, a
pattern-authority check and conflict deconfliction. All three exist to stop a
principal who ALREADY holds authority in the workspace from widening it. None
of them has anything to say here: there is no existing owner to protect, which
is the whole problem. This is the same reasoning `create_genesis_policies`
sets out for skipping them, applied to a workspace that missed its genesis.

WHAT IT DOES NOT DO. `_audit_policy_change` emits a structured record that
xb500.opteryx's log transforms build the policy-change dataset from. Run from
a laptop, that record goes to a local logger and never reaches the fleet's log
sink - so this write will NOT appear in the who/what/when of policy changes.
Note the run somewhere durable; that gap is the price of the direct write and
is not worth faking a log line over.

Document shape is copied from `create_genesis_policies` (a uuid4 hex id, and
`principal`/`role`/`pattern`/`created_at`/`updated_at`/`updated_by`) so a
policy this writes is indistinguishable from one genesis wrote. If that route
changes shape, change it here too.

Usage:
    python scripts/adopt_ownerless_workspace.py --dry-run
    python scripts/adopt_ownerless_workspace.py --apply
    python scripts/adopt_ownerless_workspace.py --workspace ichnos --principal xb500 --apply

Refuses to run if the workspace already has an owner, so it cannot be used to
mint a second one - that is `GRANT`'s job the moment the first one exists.
"""

import argparse
import datetime
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.core import _get_firestore_client  # noqa: E402
from app.core import _detect_project  # noqa: E402
from app.models.policy import workspace_policy_pattern  # noqa: E402
from app.workspaces import CATALOG_RESERVED_MARKER  # noqa: E402
from app.workspaces import _catalog_database  # noqa: E402
from app.workspaces import read_catalog_properties  # noqa: E402

POLICIES_DOC = "$policies"
ACCESS_SUBCOLLECTION = "access"


def _policies(db, workspace):
    coll = db.collection(workspace).document(POLICIES_DOC).collection(ACCESS_SUBCOLLECTION)
    return [(snap.id, snap.to_dict() or {}) for snap in coll.stream()]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--workspace", default="benchmarks")
    parser.add_argument("--principal", default="xb500", help="who becomes the owner")
    parser.add_argument(
        "--actor", default=None, help="recorded as updated_by (default: the principal)"
    )
    parser.add_argument("--apply", action="store_true", help="write the document")
    parser.add_argument("--dry-run", action="store_true", help="report only")
    args = parser.parse_args()
    if not (args.apply or args.dry_run):
        parser.error("pass --dry-run or --apply")

    workspace = args.workspace
    # Refused, not lowercased: the name is the key the policy is filed under.
    try:
        pattern = workspace_policy_pattern(workspace)
    except ValueError as exc:
        print(f"ERROR: {exc}")
        return 2
    principal = args.principal.strip()
    actor = (args.actor or principal).strip()

    project = _detect_project()
    database = _catalog_database()
    print(f"project={project} database={database} workspace={workspace}\n")
    if not project:
        print("ERROR: no GCP project resolved. Set GCP_PROJECT_ID before running.")
        return 2

    # The namespace has to be real. A name with no `$properties` is not a
    # workspace as far as the catalog is concerned, and a reserved one is a
    # held name whose access is decided outside policies entirely.
    props = read_catalog_properties(workspace)
    if props is None:
        print(f"ERROR: {workspace!r} has no $properties document; it is not a workspace.")
        return 2
    if props.get(CATALOG_RESERVED_MARKER):
        print(f"ERROR: {workspace!r} is a reserved name, not a workspace.")
        return 2
    print(f"$properties ok (billing-account-id={props.get('billing-account-id')!r})")

    db = _get_firestore_client(database)
    existing = _policies(db, workspace)
    print(f"\nexisting policies: {len(existing)}")
    for doc_id, data in existing:
        print(
            f"  {data.get('role','?'):8} {data.get('principal','?'):40} "
            f"{data.get('pattern','?')}  [{doc_id}]"
        )

    owners = [d for _, d in existing if str(d.get("role", "")).lower() == "owner"]
    if owners:
        # Not this script's job. With an owner in place the sanctioned path is
        # open again, and a second owner minted here would skip every check
        # `grant()` applies precisely to an already-owned workspace.
        print(f"\nREFUSING: {workspace!r} already has an owner. Use GRANT.")
        return 1

    clash = [
        doc_id
        for doc_id, d in existing
        if str(d.get("principal", "")).strip().lower() == principal.lower()
    ]
    if clash:
        print(f"\nREFUSING: {principal!r} already holds a policy here ({', '.join(clash)}).")
        print("Promoting an existing principal is an UPDATE, not a first-owner write.")
        return 1

    now = datetime.datetime.now(datetime.timezone.utc)
    doc_id = uuid.uuid4().hex
    policy = {
        "principal": principal,
        "role": "owner",
        "pattern": pattern,
        "created_at": now,
        "updated_at": now,
        "updated_by": actor,
    }

    path = f"{workspace}/{POLICIES_DOC}/{ACCESS_SUBCOLLECTION}/{doc_id}"
    print(f"\n{'WOULD WRITE' if args.dry_run else 'WRITING'} {path}")
    for key, value in policy.items():
        print(f"    {key}: {value!r}")

    if args.dry_run:
        print("\nDry run - nothing written.")
        return 0

    db.collection(workspace).document(POLICIES_DOC).collection(ACCESS_SUBCOLLECTION).document(
        doc_id
    ).set(policy)
    print("\nWritten.")
    print("NOTE: no audit record reached the fleet log sink - see this script's docstring.")
    print(f"Verify: GET /v1/workspaces/{workspace}/catalog should now answer for {principal!r}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

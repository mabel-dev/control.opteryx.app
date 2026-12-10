"""Hold workspace names by seeding reservation documents in Firestore.

Workspace names are globally unique and claimed first-come through
`PUT /v1/workspaces/{name}`. A name the platform wants for itself has to be
held before a customer takes it, and a taken name is not cleanly recoverable:
the access grants that create writes are the one write that cannot be taken
back (see `create_workspace`'s ordering, and billing-test-suite/STATUS.md for
the strand that motivated it).

A workspace IS a top-level collection in the `catalogs` Firestore database,
holding a `$properties` document — that is what makes the name exist and what
makes it unavailable. Reserving a name therefore means creating the namespace
itself, exactly as `catalogs/test/$properties` already does: a `$properties`
doc carrying `reserved`. This script follows that existing convention rather
than keeping a separate list of names somewhere else, so there is one place
that decides whether a name is taken.

Each `$properties` also carries a `status` of the form "reserved because ...",
so whoever finds one in Firestore in a year can tell whether the reason still
holds without coming back here. It is prose for a reader; `reserved` is the
marker.

A reserved namespace has no datasets, no billing account and no policy grants.
Turning one into a real workspace is the normal creation path on top of a name
that is already held.

Usage:
    python scripts/reserve_workspace_names.py --dry-run
    python scripts/reserve_workspace_names.py
    python scripts/reserve_workspace_names.py --only platform,demo

Idempotent. A name that already has a document is left exactly as it is —
including one that is a real customer workspace, which is reported rather than
overwritten.
"""

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.core import _get_firestore_client  # noqa: E402
from app.workspaces import _catalog_database  # noqa: E402

# The metadata document every workspace namespace carries. Its presence is what
# makes the collection — and so the name — exist.
PROPERTIES_DOC = "$properties"


# Names to hold, grouped by why. The grouping is the useful part: it says what
# question to ask of a name someone proposes adding, rather than leaving the
# set to grow by intuition. Each group's `reason` becomes the document's
# `status` unless the name has a more specific one in REASONS below.
RESERVATIONS: dict[str, dict] = {
    "non_grantable": {
        # A customer holding one of these would own a name whose grants can
        # never be written. The list that decides that is
        # `opteryx_access.RESERVED_WORKSPACES` - `validate_pattern` refuses a
        # policy over any of them, and their access is the library's implicit
        # grants - so this group must name exactly those workspaces. It is
        # spelled out rather than imported so a dry run reads as the list it
        # will write; `test_non_grantable_reservations_match_the_library`
        # holds the two together.
        "reason": (
            "access to it is decided by opteryx-access's implicit grants, not access "
            "policies, so a grant on it can never be written "
            "(opteryx_access.RESERVED_WORKSPACES)"
        ),
        "names": ("personal", "samples", "demo"),
    },
    "system_owned": {
        # Existing in the *catalog* is not the same as having a document here,
        # and it is this document that makes the name unavailable.
        "reason": "it is already a system-owned workspace",
        "names": (
            "public",
            "opteryx",
            "opteryx_store",
            "benchmarks",
            "mitre",
            "upload_contracts",
            "test_collection",
        ),
    },
    "service_routed": {
        # Not merely a name we would rather keep: a service already answers for
        # it. OData resolves `job` to the job results store (odata's
        # app/job_store.py) and never to the catalog, so a workspace by that
        # name could be created but never read there.
        "reason": (
            "a service resolves it to something other than the catalog (`job` is "
            "where OData serves job results), so a workspace by that name could never "
            "be read"
        ),
        "names": ("job",),
    },
    "platform_surface": {
        "reason": (
            "it is a name the first-party platform namespace could plausibly have used, "
            "held so the choice stays ours rather than something to negotiate back"
        ),
        "names": (
            "platform",
            "audit",
            "billing",
            "system",
            "internal",
            "core",
            "meta",
            "catalog",
            "usage",
            "metrics",
            "telemetry",
        ),
    },
    "service_names": {
        "reason": (
            "it is the name of a fleet service ({name}.opteryx.app), and a workspace "
            "sharing it makes logs, URLs and support conversations ambiguous about "
            "whether a thing is ours or a tenant's"
        ),
        "names": (
            "agent",
            "authenticate",
            "control",
            "docs",
            "flight",
            "jobs",
            "odata",
            "policy",
            "register",
            "upload",
            "web",
            "worker",
            "xb500",
        ),
    },
    "impersonation": {
        # The category worth being liberal about: a workspace can be shared
        # with every signed-in user, so a dataset under a convincingly
        # official workspace reaches people with no relationship to its owner.
        "reason": (
            "it reads as first-party, and a tenant can share a workspace with every "
            "signed-in user, so one holding it could publish data that appears to come "
            "from us"
        ),
        "names": (
            "admin",
            "administrator",
            "root",
            "official",
            "staff",
            "team",
            "support",
            "help",
            "helpdesk",
            "security",
            "abuse",
            "legal",
            "privacy",
            "moderator",
            "sysadmin",
            "operations",
            "ops",
        ),
    },
    "infrastructure": {
        "reason": (
            "it is an infrastructure or DNS-adjacent word that reads as part of the "
            "platform rather than as a tenant's workspace"
        ),
        "names": (
            "api",
            "www",
            "mail",
            "smtp",
            "ftp",
            "cdn",
            "static",
            "assets",
            "status",
            "health",
            "login",
            "signin",
            "signup",
            "auth",
            "oauth",
            "sso",
            "account",
            "accounts",
            "console",
            "dashboard",
            "portal",
        ),
    },
    "examples": {
        "reason": (
            "it is wanted for first-party shared example content, which reads as ours "
            "whoever actually holds it"
        ),
        "names": (
            "example",
            "examples",
            "sample",
            "sandbox",
            "playground",
            "tutorial",
            "tutorials",
            "training",
            "getting_started",
            "template",
            "templates",
            "acme",
        ),
    },
    "sentinels": {
        "reason": (
            "it is a value producible by accident from an empty field, a serialization "
            "bug or a placeholder left in a config, and a name nobody meant to type "
            "should not resolve to a real workspace"
        ),
        "names": (
            "test",
            "tests",
            "temp",
            "tmp",
            "scratch",
            "default",
            "none",
            "null",
            "nil",
            "undefined",
            "unknown",
            "new",
            "all",
            "any",
            "shared",
            "everyone",
            "anonymous",
            "guest",
            "fake",
        ),
    },
}

# Names whose reason is more specific than their group's.
REASONS: dict[str, str] = {
    "public": (
        "it is the platform's curated open data, maintained by the house and published "
        "through ordinary access policies (anonymous reader on public.*)"
    ),
    "personal": (
        "every personal dataset is owner-only through opteryx-access's implicit grants "
        "regardless of policy documents, so a grant on it would be misleading rather than "
        "effective"
    ),
    "samples": (
        "it holds the platform's sample datasets, readable by every signed-in identity "
        "through opteryx-access's implicit grants rather than through access policies, so "
        "a grant on it can never be written"
    ),
    "demo": (
        "it is the one workspace readable without signing in - opteryx-access grants every "
        "session, anonymous or not, read on it - so it is the platform's to fill, and a "
        "grant on it can never be written"
    ),
    "opteryx": (
        "it is the house billing account and the ops namespace it owns, including "
        "opteryx.ops.billing and opteryx.ops.audit_log"
    ),
    "platform": (
        "it is the tenant-facing platform namespace: platform.billing.* for self-service "
        "usage reporting and platform.audit.* for client-administrator audit access"
    ),
    "billing": "it is both a fleet service (billing.opteryx.app) and a platform namespace we intend to use",
    "audit": "it is the intended home of tenant-visible audit data (platform.audit.*)",
    "ops": "it is the collection holding system data under the house workspace (opteryx.ops.*)",
    "security": (
        "it reads as first-party on a subject where being impersonated is most damaging, "
        "and data under it would be taken as an advisory from us"
    ),
    "upload_contracts": (
        "it is upload.opteryx's own bookkeeping collection in the catalog database "
        "(upload.opteryx app/ports/repo.py), not a tenant workspace"
    ),
    "test_collection": (
        "it is a leftover top-level collection with no owner, and a customer claiming it "
        "would inherit whatever is in it"
    ),
}


def status_for(name: str, group_reason: str) -> str:
    """The document's `status`, as a sentence someone reading Firestore can act on."""
    return f"reserved because {REASONS.get(name, group_reason).format(name=name)}"


def _resolved() -> dict[str, str]:
    """{name: status}, with duplicate and non-lowercase names rejected."""
    seen: dict[str, str] = {}
    origin: dict[str, str] = {}

    for group, spec in RESERVATIONS.items():
        for name in spec["names"]:
            if name in seen:
                raise ValueError(f"{name!r} listed in both {origin[name]!r} and {group!r}")
            if name != name.lower():
                # The create route rejects a name that is not already lowercase,
                # so an uppercase reservation would hold nothing reachable.
                raise ValueError(f"reservation {name!r} must be lowercase")
            seen[name] = status_for(name, spec["reason"])
            origin[name] = group

    unknown = sorted(set(REASONS) - set(seen))
    if unknown:
        raise ValueError(f"REASONS entries for names not reserved: {', '.join(unknown)}")

    return dict(sorted(seen.items()))


def _has_policies(db, name: str) -> bool:
    return next(db.collection(name).document("$policies").collection("access").stream(), None) is not None


def reserve(reservations: dict[str, str], dry_run: bool) -> int:
    database = _catalog_database()
    db = _get_firestore_client(database)
    print(f"database={database}\n")

    created = marked = already = in_use = 0

    for name, reserved_status in reservations.items():
        ref = db.collection(name).document(PROPERTIES_DOC)
        snap = ref.get()
        if snap.exists:
            data = snap.to_dict() or {}
            if "reserved" in data:
                already += 1
            elif data.get("billing-account-id") is None and not _has_policies(db, name):
                # SEC-06 CTRL-2: a namespace nobody owns or pays for is
                # claimable by any billing admin. The marker is MERGED in, so
                # every field already on the document is kept; an existing
                # `status` moves to `previous-status` rather than being lost.
                marked += 1
                print(f"  {'WOULD MARK' if dry_run else 'MARKED'}   {name} (unowned, keeps {sorted(data)})\n             {reserved_status}")
                if not dry_run:
                    marker = {
                        "reserved": True,
                        "status": reserved_status,
                        "reserved_at": int(time.time() * 1000),
                    }
                    if "status" in data:
                        marker["previous-status"] = data["status"]
                    ref.update(marker)
            else:
                # A real workspace under a name we wanted. Never overwritten:
                # $properties carries deletion/egress guards and the owning
                # billing account, and clobbering it would detach live data.
                in_use += 1
                print(f"  IN USE   {name} (billing-account-id={data.get('billing-account-id')!r})")
            continue

        created += 1
        print(f"  {'WOULD RESERVE' if dry_run else 'RESERVED'} {name}\n             {reserved_status}")
        if not dry_run:
            # Creating this document is what creates the `catalogs/{name}`
            # collection, and so the workspace name.
            ref.set(
                {
                    "reserved": True,
                    "status": reserved_status,
                    "reserved_at": int(time.time() * 1000),
                }
            )

    print(
        f"\n{created} {'to reserve' if dry_run else 'reserved'}, "
        f"{marked} unowned existing {'to mark' if dry_run else 'marked'}, "
        f"{already} already reserved, {in_use} already a real workspace"
    )
    return in_use


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="report without writing")
    parser.add_argument("--only", help="comma-separated subset of names to act on")
    args = parser.parse_args()

    reservations = _resolved()
    if args.only:
        requested = [n.strip() for n in args.only.split(",") if n.strip()]
        unknown = sorted(set(requested) - set(reservations))
        if unknown:
            parser.error(f"not in RESERVATIONS: {', '.join(unknown)}")
        reservations = {n: reservations[n] for n in requested}

    print(f"{len(reservations)} name(s){' (dry run)' if args.dry_run else ''}\n")
    # Non-zero when a name we wanted is already a customer's, so a CI or
    # deploy step calling this notices rather than reading "done".
    return 1 if reserve(reservations, args.dry_run) else 0


if __name__ == "__main__":
    raise SystemExit(main())

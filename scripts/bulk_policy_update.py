#!/usr/bin/env python3
"""Bulk-manage access policies against a running policy.opteryx instance.

For organizations that need to act on many policies at once -- offboarding a
user from every workspace they had access to, or granting the same role to a
list of users in one workspace -- rather than clicking through each policy
individually.

This talks to the public /v1/access HTTP API only (the same API any other
client uses), so every existing server-side rule still applies: you can't
grant/revoke your own access, you need owner/admin authority over the
specific pattern you're touching, and every change is still recorded through
the service's normal audit log.

Caveat: this service has no "list all workspaces" endpoint, so `revoke`
can only check the workspaces you pass it -- it cannot discover every
workspace a user has access to on its own. Supply the full list your
organization cares about.

Usage:
    export OPTERYX_TOKEN=eyJ...

    # Preview removing 'alice' from three workspaces, no changes made
    python scripts/bulk_policy_update.py revoke --identity alice \\
        --workspaces analytics,billing,ops --dry-run

    # Actually remove her (prompts for confirmation unless --yes)
    python scripts/bulk_policy_update.py revoke --identity alice \\
        --workspaces analytics,billing,ops

    # Grant 'reader' on analytics.sales.* to a list of users
    python scripts/bulk_policy_update.py grant --workspace analytics \\
        --pattern analytics.sales.* --role reader \\
        --identities alice,bob,carol
"""

from __future__ import annotations

import argparse
import os
import sys

import requests

# This script came over from policy.opteryx, which is now served by
# control.opteryx. policy.opteryx.app remains a permanent alias, so `--base-url`
# still accepts it.
DEFAULT_BASE_URL = "https://control.opteryx.app"


def _client(base_url: str, token: str) -> requests.Session:
    session = requests.Session()
    session.headers.update({"Authorization": f"Bearer {token}"})
    session.base_url = base_url.rstrip("/")  # type: ignore[attr-defined]
    return session


def _get(session: requests.Session, path: str) -> requests.Response:
    return session.get(f"{session.base_url}{path}", timeout=10)  # type: ignore[attr-defined]


def _post(session: requests.Session, path: str, json: dict) -> requests.Response:
    return session.post(f"{session.base_url}{path}", json=json, timeout=10)  # type: ignore[attr-defined]


def _delete(session: requests.Session, path: str) -> requests.Response:
    return session.delete(f"{session.base_url}{path}", timeout=10)  # type: ignore[attr-defined]


def _error_detail(resp: requests.Response) -> str:
    try:
        return resp.json().get("detail", resp.text)
    except ValueError:
        return resp.text


def find_policies_for_identity(session: requests.Session, workspace: str, identity: str) -> list[dict]:
    """Return every policy document in `workspace` whose principal is `identity`.

    Fetches the full workspace policy list and filters client-side --
    list_workspace_policies has no server-side identity filter.
    """
    resp = _get(session, f"/v1/access/workspace/{workspace}")
    if resp.status_code == 403:
        print(f"  [{workspace}] skipped: no owner/admin authority here")
        return []
    if resp.status_code == 404:
        print(f"  [{workspace}] skipped: workspace not found")
        return []
    if not resp.ok:
        print(f"  [{workspace}] skipped: {resp.status_code} {_error_detail(resp)}")
        return []

    principals = resp.json().get("principals", [])
    return [p for p in principals if p.get("identity") == identity]


def cmd_revoke(args: argparse.Namespace) -> int:
    session = _client(args.base_url, args.token)
    workspaces = [w.strip() for w in args.workspaces.split(",") if w.strip()]

    print(f"Scanning {len(workspaces)} workspace(s) for policies granted to {args.identity!r}...")
    to_delete: list[tuple[str, dict]] = []
    for workspace in workspaces:
        matches = find_policies_for_identity(session, workspace, args.identity)
        for policy in matches:
            to_delete.append((workspace, policy))
            print(f"  [{workspace}] found: {policy['role']} on {policy['pattern']} (policy {policy['policy']})")

    if not to_delete:
        print("Nothing to revoke.")
        return 0

    print(f"\n{len(to_delete)} polic{'y' if len(to_delete) == 1 else 'ies'} would be deleted.")
    if args.dry_run:
        print("Dry run -- no changes made.")
        return 0

    if not args.yes:
        answer = input("Proceed with deletion? [y/N] ").strip().lower()
        if answer != "y":
            print("Aborted.")
            return 1

    failures = 0
    for workspace, policy in to_delete:
        resp = _delete(session, f"/v1/access/workspace/{workspace}/policies/{policy['policy']}")
        if resp.ok:
            print(f"  [{workspace}] deleted policy {policy['policy']}")
        else:
            failures += 1
            print(f"  [{workspace}] FAILED to delete {policy['policy']}: {resp.status_code} {_error_detail(resp)}")

    print(f"\nDone: {len(to_delete) - failures} deleted, {failures} failed.")
    return 1 if failures else 0


def cmd_grant(args: argparse.Namespace) -> int:
    session = _client(args.base_url, args.token)
    identities = [i.strip() for i in args.identities.split(",") if i.strip()]

    print(
        f"Granting {args.role!r} on {args.pattern!r} in workspace {args.workspace!r} "
        f"to {len(identities)} identit{'y' if len(identities) == 1 else 'ies'}..."
    )
    if args.dry_run:
        for identity in identities:
            print(f"  [dry-run] would grant to {identity}")
        return 0

    failures = 0
    for identity in identities:
        resp = _post(
            session,
            f"/v1/access/workspace/{args.workspace}/policies",
            {"principal": {"identity": identity}, "role": args.role, "pattern": args.pattern},
        )
        if resp.ok:
            print(f"  granted to {identity} (policy {resp.json().get('policy')})")
        else:
            failures += 1
            print(f"  FAILED for {identity}: {resp.status_code} {_error_detail(resp)}")

    print(f"\nDone: {len(identities) - failures} granted, {failures} failed.")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--base-url",
        default=os.environ.get("OPTERYX_POLICY_URL", DEFAULT_BASE_URL),
        help="Base URL of the policy.opteryx service (env: OPTERYX_POLICY_URL).",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("OPTERYX_TOKEN"),
        help="Bearer token to authenticate with (env: OPTERYX_TOKEN, preferred over this flag).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without applying them.")

    subparsers = parser.add_subparsers(dest="command", required=True)

    revoke = subparsers.add_parser("revoke", help="Remove one identity's access from a list of workspaces.")
    revoke.add_argument("--identity", required=True, help="Identity to revoke (username, email, or subject).")
    revoke.add_argument(
        "--workspaces", required=True, help="Comma-separated list of workspaces to check and revoke from."
    )
    revoke.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")
    revoke.set_defaults(func=cmd_revoke)

    grant = subparsers.add_parser("grant", help="Grant the same role+pattern to a list of identities.")
    grant.add_argument("--workspace", required=True, help="Workspace to grant access in.")
    grant.add_argument("--pattern", required=True, help="Resource pattern to grant (e.g. 'analytics.sales.*').")
    grant.add_argument("--role", required=True, choices=["owner", "admin", "writer", "reader"])
    grant.add_argument("--identities", required=True, help="Comma-separated list of identities to grant access to.")
    grant.set_defaults(func=cmd_grant)

    args = parser.parse_args(argv)

    if not args.token:
        parser.error("no token provided -- set OPTERYX_TOKEN or pass --token")

    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

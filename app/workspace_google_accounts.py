"""The Google service account made for each workspace with its own Iceberg catalog.

opteryx-iceberg opens a workspace's Google catalog and `gs://` files as this account and no
other. The customer grants it access, so a workspace that names another customer's catalog or
bucket is refused by Google.

The accounts have a Google project to themselves (`WORKSPACE_ACCOUNTS_PROJECT`), where the
engine may act as any of them. Names are random: one made from the workspace's name would
hand whoever reuses that name the access its last owner was given.

DROP WORKSPACE is SQL that control never sees, so nothing here runs when a workspace goes.
`delete_unused`, run daily, deletes the accounts that no workspace records.
"""

import datetime
import secrets

from google.auth.transport.requests import AuthorizedSession

from app.workspaces import PROPERTIES_DOC
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

PROJECT_CONFIG = "WORKSPACE_ACCOUNTS_PROJECT"

_IAM = "https://iam.googleapis.com/v1"
_TIMEOUT_SECONDS = 30
_MADE = "Made by control at "
# An account is made just before its workspace records it.
_KEEP_FOR = datetime.timedelta(hours=1)


class AccountsNotConfigured(RuntimeError):
    """This deployment has no project to make workspace accounts in."""


def _project() -> str:
    project = get_config(PROJECT_CONFIG)
    if not project:
        raise AccountsNotConfigured(f"{PROJECT_CONFIG} is not configured")
    return project


def _session() -> AuthorizedSession:
    import google.auth

    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(credentials)


def create(workspace: str) -> str:
    """Make an account for `workspace`; its email."""
    made = datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
    response = _session().post(
        f"{_IAM}/projects/{_project()}/serviceAccounts",
        json={
            "accountId": f"ws-{secrets.token_hex(12)}",
            "serviceAccount": {"displayName": workspace[:100], "description": _MADE + made},
        },
        timeout=_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    return response.json()["email"]


def _listed(session, project: str) -> list:
    accounts, page = [], ""
    while True:
        response = session.get(
            f"{_IAM}/projects/{project}/serviceAccounts",
            params={"pageSize": 100, "pageToken": page},
            timeout=_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        answer = response.json()
        accounts.extend(answer.get("accounts") or [])
        page = answer.get("nextPageToken")
        if not page:
            return accounts


def _made_before(account: dict, when: datetime.datetime) -> bool:
    """False for an account control did not make, which is not control's to delete."""
    description = account.get("description") or ""
    return description.startswith(_MADE) and (
        datetime.datetime.fromisoformat(description.removeprefix(_MADE)) < when
    )


def delete_unused(catalogs_db, account_property: str) -> dict:
    """Delete the accounts that no workspace records under `account_property`."""
    session, project = _session(), _project()
    old = datetime.datetime.now(datetime.UTC) - _KEEP_FOR
    # Listed before the workspaces are read: one made since is not in the list.
    accounts = _listed(session, project)
    workspaces = [
        snapshot.to_dict()
        for snapshot in catalogs_db.get_all(
            [root.document(PROPERTIES_DOC) for root in catalogs_db.collections()]
        )
        if snapshot.exists
    ]
    if not workspaces:
        raise RuntimeError("found no workspaces: every account would have been deleted")
    used = {properties.get(account_property) for properties in workspaces}

    deleted = 0
    for account in accounts:
        email = account["email"]
        if email in used or not _made_before(account, old):
            continue
        response = session.delete(
            f"{_IAM}/projects/{project}/serviceAccounts/{email}", timeout=_TIMEOUT_SECONDS
        )
        if response.status_code != 404:
            response.raise_for_status()
        deleted += 1
        logger.audit(
            {
                "event": "workspace.google_account_deleted",
                "account": email,
                "workspace": account.get("displayName"),
            }
        )
    return {"accounts": len(accounts), "deleted": deleted}

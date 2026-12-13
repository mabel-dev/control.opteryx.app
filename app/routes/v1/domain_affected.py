"""People already elsewhere when a domain is verified: list, grandfather, migrate (DOM-10).

docs/design/domain-locking.md §6.3. Verification never moves anyone. It
reports, and the claiming account's billing_admins decide, person by person:

- **grandfather** - leave them where they are, recorded: `domain_exempt: true`
  on their existing member row, which `check_assignment` honours (§6.5 step 2).
  Audited `domain.grandfathered`.
- **migrate** - move them in: the old member row deleted and an active
  `member` row written on the claiming account, in one transaction, with the
  claim's default workspaces granted. Audited `domain.migrated` with both
  account ids.

**Affected** means a person (never a service account) holding an active or
pending membership of ANOTHER billing account, with a recorded address the claim
covers - its domain, or a subdomain under `allow_subdomains` - that is not on
its guest list. Every recorded address counts, confirmed or not, exactly as the
lock counts them; but migrating someone needs a confirmed one, the same proof
auto-join needs (DOM-8), or an admin could pull a stranger into their account
on an address that stranger never proved.

A person is not `migratable` while any of these `blockers` hold (§6.3):

  `email_not_confirmed`      no confirmed address in the domain
  `sole_billing_admin`       the only active billing_admin of their account -
                             migrating them would strand an account with bills
                             and nobody able to pay them
  `service_account_contact`  the contact for a service account there;
                             `remove_member` refuses the same, and migration
                             does not route around it

Nothing else moves (§6.3 constraint 1). Workspaces billed to the old account
keep billing to it, and grants the person holds in them are left as they are,
as `remove_member` leaves them. A person who is the last one in their account
is reported with `leaves_account_empty` and that account's workspaces, so the
admin can see what they would orphan.

Listing scans every member row: fine for the population this service has, and
the first thing to index if it ever is not.
"""

from __future__ import annotations

import time
from typing import Any
from typing import Dict
from typing import Literal
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from google.api_core.exceptions import AlreadyExists
from google.cloud import firestore
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger
from pydantic import BaseModel
from pydantic import ConfigDict

from app.routes.v1 import domain_docs
from app import domain_claims
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.billing_accounts import MEMBERS_SUBCOLLECTION
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import _members_collection
from app.billing_accounts import member_is_person
from app.billing_accounts import new_domain_join_member_doc
from app.core import _get_firestore_client
from app.idp_policy import account_has_policy
from app.idp_policy import set_idp_bound
from app.routes.v1 import domains as domains_routes
from app.routes.v1.domain_join import _grant_default_workspaces
from app.routes.v1.domain_lock import require_assignment_allowed
from app.routes.v1.members import _service_accounts_contacted_by
from app.workspaces import workspaces_billed_to_account

logger = get_logger()
router = APIRouter(tags=["Domains"])

MIGRATE_ROLE = "member"
BLOCKER_UNCONFIRMED = "email_not_confirmed"
BLOCKER_SOLE_ADMIN = "sole_billing_admin"
BLOCKER_CONTACT = "service_account_contact"


def _db():
    return _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))


def _enforcing_claim(db, account_id: str, domain: str) -> dict:
    snap = domains_routes._domains_collection(db, account_id).document(domain).get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        )
    claim = snap.to_dict() or {}
    current = domain_claims.claim_status(claim)
    if current not in domain_claims.ENFORCING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "claim_not_verified",
                "status": current,
                "message": "only a verified claim has affected users",
            },
        )
    return claim


def _covers(domain: str, claim: dict, address: str) -> bool:
    address_domain = address.partition("@")[2]
    if address_domain == domain:
        return True
    return bool(claim.get("allow_subdomains")) and address_domain.endswith(f".{domain}")


def _covered(raw_emails, domain: str, claim: dict) -> list[str]:
    out = []
    for raw in raw_emails:
        try:
            address = domain_claims.normalize_email(raw)
        except ValueError:
            continue
        if (
            _covers(domain, claim, address)
            and not domain_claims._guest_listed(address, claim)
            and address not in out
        ):
            out.append(address)
    return out


def _people(db, account_id: str) -> list[dict]:
    return [
        snap.to_dict() or {}
        for snap in _members_collection(db, account_id).stream()
        if member_is_person(snap.to_dict() or {})
        and (snap.to_dict() or {}).get("status") in ("active", "pending")
    ]


def _assess(db, domain: str, claim: dict, account_id: str, row: dict) -> Optional[dict]:
    """The affected-user entry for one member row elsewhere, or None if unaffected."""
    identity = row.get("identity")
    covered = _covered(domain_claims.identity_emails(db, identity), domain, claim)
    if not covered:
        return None
    confirmed = _covered(domain_claims.confirmed_identity_emails(db, identity), domain, claim)

    others = [p for p in _people(db, account_id) if p.get("identity") != identity]
    blockers = []
    if not confirmed:
        blockers.append(BLOCKER_UNCONFIRMED)
    if row.get("role") == "billing_admin" and not any(
        p.get("role") == "billing_admin" and p.get("status") == "active" for p in others
    ):
        blockers.append(BLOCKER_SOLE_ADMIN)
    if _service_accounts_contacted_by(db, account_id, identity):
        blockers.append(BLOCKER_CONTACT)

    account = _account_ref(db, account_id).get()
    entry = {
        "identity": identity,
        "email": (confirmed or covered)[0],
        "account_id": account_id,
        "account_name": (account.to_dict() or {}).get("name") if account.exists else None,
        "role": row.get("role"),
        "status": row.get("status"),
        "added_at": row.get("added_at"),
        "grandfathered": bool(row.get("domain_exempt")),
        "migratable": not blockers,
        "blockers": blockers,
        "leaves_account_empty": not others,
    }
    if not others:
        try:
            entry["account_workspaces"] = workspaces_billed_to_account(account_id)
        except Exception as exc:  # noqa: BLE001 - a report, not a decision
            logger.error(f"domain_affected: workspaces unreadable for {account_id}: {exc}")
            entry["account_workspaces"] = None
    return entry


def affected_users(db, account_id: str, domain: str, claim: dict) -> list[dict]:
    """Everyone in another account whom `account_id`'s claim on `domain` covers."""
    users = []
    for snap in db.collection_group(MEMBERS_SUBCOLLECTION).stream():
        row = snap.to_dict() or {}
        other = snap.reference.parent.parent.id
        if other == account_id or not member_is_person(row):
            continue
        if row.get("status") not in ("active", "pending"):
            continue
        row.setdefault("identity", snap.id)
        entry = _assess(db, domain, claim, other, row)
        if entry is not None:
            users.append(entry)
    return sorted(users, key=lambda u: (u["account_id"], u["identity"]))


def affected_summary(db, account_id: str, domain: str, claim: dict) -> Optional[dict]:
    """`{count, sample}` for verify's response; None if it could not be read.

    Never allowed to fail a verification: the claim is already verified by the
    time this runs, and the listing route answers the question in full.
    """
    try:
        users = affected_users(db, account_id, domain, claim)
    except Exception as exc:  # noqa: BLE001
        logger.error(f"domain_affected: summary failed for {domain}: {exc}")
        return None
    return {
        "count": len(users),
        "sample": [{"identity": u["identity"], "email": u["email"]} for u in users[:5]],
    }


def _setup(account_id: str, domain: str, claims: dict):
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = domains_routes._parse_domain(domain)
    db = _db()
    domains_routes._get_account_or_404(db, account_id)
    domains_routes._require_billing_admin(db, account_id, identity)
    return identity, domain, db, _enforcing_claim(db, account_id, domain)


@router.get(
    "/v1/accounts/{account_id}/domains/{domain}/affected",
    status_code=status.HTTP_200_OK,
    **domain_docs.LIST_AFFECTED,
)
def list_affected(
    account_id: str, domain: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """People in other accounts whose address this verified claim covers.

    billing_admin of the claiming account. Each entry says whether they can be
    migrated and, if not, why (`blockers`), and whether they are already
    grandfathered.
    """
    _, domain, db, claim = _setup(account_id, domain, claims)
    users = affected_users(db, account_id, domain, claim)
    return {"count": len(users), "users": users}


class AffectedAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["grandfather", "migrate"]
    role: str = MIGRATE_ROLE


@firestore.transactional
def _commit_migration(
    transaction, db, identity: str, from_account: str, to_account: str, doc: dict
):
    old_ref = _member_ref(db, from_account, identity)
    new_ref = _member_ref(db, to_account, identity)
    old = old_ref.get(transaction=transaction)
    if not old.exists or (old.to_dict() or {}).get("status") not in ("active", "pending"):
        return False
    transaction.delete(old_ref)
    transaction.create(new_ref, doc)
    return True


@router.post(
    "/v1/accounts/{account_id}/domains/{domain}/affected/{identity}",
    status_code=status.HTTP_200_OK,
    **domain_docs.ACT_ON_AFFECTED,
)
def act_on_affected(
    account_id: str,
    domain: str,
    identity: str,
    body: AffectedAction,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Grandfather or migrate one affected person (§6.3).

    404 if they are not affected by this claim; 409 `not_migratable` with the
    blockers if a migration is refused; 400 for any role but `member`.
    """
    actor, domain, db, claim = _setup(account_id, domain, claims)
    if body.role != MIGRATE_ROLE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "invalid_role", "message": "a migrated person joins as member"},
        )

    entry = next(
        (u for u in affected_users(db, account_id, domain, claim) if u["identity"] == identity),
        None,
    )
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="not an affected user of this claim"
        )
    from_account = entry["account_id"]
    now = int(time.time())

    if body.action == "grandfather":
        _member_ref(db, from_account, identity).update(
            {
                "domain_exempt": True,
                "domain_exempt_by": actor,
                "domain_exempt_at": now,
                "domain_exempt_domain": domain,
            }
        )
        logger.audit(
            {
                "event": "domain.grandfathered",
                "actor": actor,
                "identity": identity,
                "account_id": account_id,
                "from_account_id": from_account,
                "domain": domain,
                "timestamp": now,
            }
        )
        return {
            "identity": identity,
            "action": "grandfather",
            "from_account_id": from_account,
            "to_account_id": from_account,
        }

    if not entry["migratable"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "not_migratable",
                "blockers": entry["blockers"],
                "message": "resolve the blockers before migrating this person",
            },
        )
    # The lock's own question, of the account they are moving into. Allowed
    # for the holder - unless their addresses conflict across organisations.
    require_assignment_allowed(db, identity=identity, target_account_id=account_id, actor=actor)

    account = _account_ref(db, account_id).get().to_dict() or {}
    min_age_ms = account.get("member_min_age_ms")
    if min_age_ms is None:
        min_age_ms = DEFAULT_MEMBER_MIN_AGE_MS
    doc = {
        **new_domain_join_member_doc(identity, domain, min_age_ms),
        "migrated_from": from_account,
    }
    try:
        moved = _commit_migration(db.transaction(), db, identity, from_account, account_id, doc)
    except AlreadyExists as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="already a member of this account"
        ) from exc
    except ValueError as exc:
        if domains_routes._is_exhausted_retries(exc):
            raise domains_routes._contended() from exc
        raise
    if not moved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="their membership changed while this was being decided; reload and try again",
        )

    # They now answer to this account's sign-in rules, and no longer to the old
    # one's: a stale binding is a denial waiting to happen (see remove_member).
    if account_has_policy(db, account_id):
        set_idp_bound(db, identity, account_id=account_id, bound=True)
    else:
        set_idp_bound(db, identity, account_id=None, bound=False)

    workspaces = _grant_default_workspaces(
        identity, account_id, domain, claim.get("default_workspaces") or []
    )
    logger.audit(
        {
            "event": "domain.migrated",
            "actor": actor,
            "identity": identity,
            "account_id": account_id,
            "from_account_id": from_account,
            "to_account_id": account_id,
            "domain": domain,
            "workspaces": workspaces,
            "timestamp": now,
        }
    )
    return {
        "identity": identity,
        "action": "migrate",
        "from_account_id": from_account,
        "to_account_id": account_id,
        "workspaces": workspaces,
    }

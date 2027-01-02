"""`/v1/accounts/{account_id}/members` endpoints (BILL-4).

Document shapes and collection-group membership-exclusivity helpers live in
`app/billing_accounts.py` (BILL-1, already implemented) - this module is
just the HTTP surface described in docs/design/api-v2.md's Members section
and docs/design/implementation-tickets.md's BILL-4 entry.

Invite emails are sent by calling register.opteryx's `POST
/invitations/email` (REG-2, already implemented in the sibling
register.opteryx repo) - per api-v2.md, that call forwards the *original
caller's* JWT (the inviting billing_admin's own bearer token) rather than
minting or holding a service-to-service credential, so register.opteryx's
audit trail attributes the send to the actual human, not to billing.opteryx
itself.
"""

import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

import requests
from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app import domain_claims
from app import notifications
from app.routes.v1 import domain_docs
from app.routes.v1.domain_lock import require_assignment_allowed
from app.routes.v1.domain_lock import token_email
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.billing_accounts import ROLE_SERVICE_ACCOUNT
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import _members_collection
from app.billing_accounts import find_existing_membership
from app.billing_accounts import member_is_person
from app.billing_accounts import new_member_doc
from opteryx_shared_services.config import get_config
from app.core import _get_firestore_client
from app.idp_policy import account_has_policy
from app.idp_policy import set_idp_bound
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Members"])

VALID_ROLES = {"billing_admin", "member"}

# Default matches the fleet convention for inter-service base URLs, e.g.
# AUTH_URL in app/auth/deps.py and register.opteryx's own AUTH_URL/
# FRONTEND_URL env vars: "{SERVICE}_URL", defaulting to
# "https://{service}.opteryx.app".
_REGISTER_URL_ENV = "REGISTER_URL"
_REGISTER_URL_DEFAULT = "https://register.opteryx.app"

# Where the invite email's button goes: Billing, which shows a pending invite
# with Accept / Decline (`GET /v1/invitations/me`). Without it register.opteryx
# derived `{FRONTEND_URL}/accounts/{id}/accept-invite`, a page that never
# existed - every invite email linked to a 404.
_STUDIO_URL_ENV = "STUDIO_URL"
_STUDIO_URL_DEFAULT = "https://opteryx.app"
INVITE_ACCEPT_PATH = "/studio/billing.html"


def _invite_notification_id(account_id: str, invited_at) -> str:
    """One bell per invite: a re-invite (fresh `invited_at`) is a new one, a
    retried request for the same invite is the same one."""
    return f"invite-{account_id}-{invited_at}"


def _notify_invitee(invitee: str, account_id: str, account_name: str, doc: dict) -> None:
    """Tell the invitee in Studio as well as by email. The bell opens Billing,
    where the invite is shown with Accept / Decline, and expires with it.

    Best-effort: notifications live in another database, so this cannot share
    the invite's write, and a bell that failed must not cost the invite - the
    email is still sent and Billing still shows it.
    """
    as_ = "an administrator" if doc.get("role") == "billing_admin" else "a member"
    try:
        notifications.create(
            invitee,
            notification_id=_invite_notification_id(account_id, doc.get("invited_at")),
            kind="billing.invited",
            title=f"You've been invited to {account_name}",
            body=(
                f"{doc.get('invited_by')} invited you to join {account_name} as {as_}. "
                "Accept or decline it on Billing."
            ),
            target={"url": INVITE_ACCEPT_PATH},
            severity="action",
            expires_at=doc.get("invite_expires_at"),
        )
    except Exception as exc:  # noqa: BLE001 - the invite stands without its bell
        logger.error(f"invite_member: notification failed for {invitee}: {exc}")


def _dismiss_invite_notification(invitee: str, account_id: str, member: dict) -> None:
    """The invite was accepted, declined or withdrawn: its bell is done with."""
    try:
        notifications.dismiss(
            invitee, _invite_notification_id(account_id, member.get("invited_at"))
        )
    except Exception as exc:  # noqa: BLE001 - a stale bell is harmless; it expires
        logger.warning(f"invite notification not dismissed for {invitee}: {exc}")


class InviteMemberRequest(BaseModel):
    # Deliberately two separate fields, not one `identity_or_email` - this
    # fleet's identities (JWT `sub`) are short usernames (`bastian`, `xb500`,
    # `ginny`), not email addresses. `identity` has to be the exact string
    # the invitee's JWT `sub` will carry, because that's what `accept_invite`
    # matches the path parameter against - resolving/guessing it from an
    # email would silently create an invite nobody can ever accept. `email`
    # is what actually gets dispatched to register.opteryx; passing the
    # identity there instead (the previous behavior) meant invites failed
    # to send outright for any identity that wasn't itself a valid email.
    identity: str
    email: str
    role: str


class UpdateMemberRoleRequest(BaseModel):
    role: str


# --------------------------------------------------------------------------
# Firestore helpers local to the HTTP layer (404/403 mapping). Doc-shape
# helpers themselves live in app/billing_accounts.py.
# --------------------------------------------------------------------------


def _get_account(db, account_id: str) -> dict:
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="billing account not found")
    data = snap.to_dict() or {}
    data["id"] = account_id
    return data


def _get_membership(db, account_id: str, identity: str) -> Optional[dict]:
    snap = _member_ref(db, account_id, identity).get()
    if not snap.exists:
        return None
    return snap.to_dict() or {}


def _require_active_member(db, account_id: str, identity: str) -> dict:
    """404, not 403, for the same reason as accounts.py's version of this
    check: an account another caller belongs to shouldn't be distinguishable
    from one that doesn't exist, and a caller who isn't a member shouldn't
    be able to tell membership-only resources like this one apart from
    the account itself being gone."""
    member = _get_membership(db, account_id, identity)
    if not member or member.get("status") != "active" or not member_is_person(member):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="account not found")
    return member


def _require_billing_admin(db, account_id: str, identity: str) -> dict:
    member = _require_active_member(db, account_id, identity)
    if member.get("role") != "billing_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="billing_admin role required"
        )
    return member


def _send_invite_email(*, invitee_email: str, account_id: str, account_name: str, authorization: str) -> None:
    """Call register.opteryx's REG-2 endpoint, forwarding the caller's JWT.

    register.opteryx treats the email send itself as best-effort (it logs a
    MailerSend failure but still returns 202) - so success here is only
    proof the request was accepted, not proof of delivery. A failure to
    reach register.opteryx at all, or any non-202 response, means the
    invite genuinely didn't get dispatched and must surface as a real error
    from this endpoint rather than being swallowed.
    """
    register_url = get_config(_REGISTER_URL_ENV, _REGISTER_URL_DEFAULT)
    try:
        resp = requests.post(
            f"{register_url.rstrip('/')}/invitations/email",
            json={
                "invitee_email": invitee_email,
                "account_id": account_id,
                "account_name": account_name,
                "accept_url": get_config(_STUDIO_URL_ENV, _STUDIO_URL_DEFAULT).rstrip("/")
                + INVITE_ACCEPT_PATH,
            },
            headers={"Authorization": authorization},
            timeout=5.0,
        )
    except requests.RequestException as exc:
        logger.exception("invite_member: failed to reach register.opteryx")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="failed to send invite email: could not reach register.opteryx",
        ) from exc

    if resp.status_code != 202:
        logger.error(
            f"invite_member: register.opteryx returned {resp.status_code}: {resp.text}"
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"register.opteryx returned unexpected status {resp.status_code}",
        )


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------


@router.post(
    "/v1/accounts/{account_id}/members",
    status_code=status.HTTP_201_CREATED,
    **domain_docs.INVITE_MEMBER,
)
def invite_member(
    account_id: str,
    body: InviteMemberRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
    authorization: Optional[str] = Header(None),
) -> dict:
    """Invite a new member. Only existing billing_admins of this account may invite.

    409 if the invitee already has an active/pending membership on another
    account (checked via the collection-group `find_existing_membership`
    query). Re-inviting an identity that's still `pending` *on this same
    account* resets the 7-day clock instead of erroring - a fresh
    `new_member_doc` is written over the existing pending doc.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    role = body.role
    if role not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"role must be one of {sorted(VALID_ROLES)}",
        )
    invitee = (body.identity or "").strip()
    invitee_email = (body.email or "").strip()
    if not invitee:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="identity required")
    if not invitee_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="email required")

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account(db, account_id)
    _require_billing_admin(db, account_id, caller_identity)

    existing = find_existing_membership(db, invitee)

    # The domain lock (domain-locking.md §6.2), ahead of the membership-
    # elsewhere 409s: it applies to an address with no membership at all,
    # which is exactly the case `find_existing_membership` returns None for.
    # The invite's address counts alongside every address the invitee has
    # already signed in with.
    require_assignment_allowed(
        db,
        identity=invitee,
        target_account_id=account_id,
        actor=caller_identity,
        extra_emails=[invitee_email],
        existing_member=existing if existing and existing.get("_account_id") == account_id else None,
        about_someone_else=True,
    )

    if existing:
        if existing.get("_account_id") != account_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="invitee already has an active or pending membership on another billing account",
            )
        if existing.get("status") == "active":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="invitee is already an active member of this account",
            )
        # status == "pending" on this same account: fall through and
        # overwrite with a fresh invite doc, resetting the 7-day clock.

    if not authorization:
        # require_bearer_token already enforced a bearer header is present;
        # this should be unreachable in practice, but fail loudly rather
        # than silently calling register.opteryx with no auth.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="missing bearer token to forward"
        )

    member_ref = _member_ref(db, account_id, invitee)
    doc = new_member_doc(identity=invitee, role=role, invited_by=caller_identity)
    member_ref.set(doc)

    # Send *after* writing, not before: register.opteryx's own send is
    # best-effort, so if we sent first and then failed to write, the invitee
    # could receive a real email pointing at an invite that doesn't exist.
    # Writing first and rolling back on send failure avoids both bad states:
    # a delivered email with nothing to accept, and (this bug, now fixed) an
    # orphaned pending doc that silently occupies the invitee's exclusive
    # membership slot for the rest of the 7-day TTL when the send fails.
    try:
        _send_invite_email(
            invitee_email=invitee_email,
            account_id=account_id,
            account_name=account.get("name"),
            authorization=authorization,
        )
    except HTTPException:
        member_ref.delete()
        raise

    _notify_invitee(invitee, account_id, account.get("name") or account_id, doc)
    return doc


@router.get("/v1/accounts/{account_id}/members", status_code=status.HTTP_200_OK)
def list_members(
    account_id: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> List[dict]:
    """List members. Any active member of the account may list.

    Expired pending rows (`now > invite_expires_at`) are filtered out of the
    response and lazily deleted from Firestore when encountered - no
    separate sweep job, per api-v2.md.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account(db, account_id)
    _require_active_member(db, account_id, caller_identity)

    now_ms = int(time.time() * 1000)
    members: List[dict] = []
    for snap in _members_collection(db, account_id).stream():
        data = snap.to_dict() or {}
        # Service accounts share this collection but are not people, and the
        # only two actions this list offers - change role, remove - both
        # refuse them. They are listed by
        # GET /v1/accounts/{id}/service-accounts, which also reports the quota.
        if not member_is_person(data):
            continue
        if data.get("status") == "pending":
            expires_at = data.get("invite_expires_at")
            if expires_at is not None and now_ms > expires_at:
                snap.reference.delete()
                continue
        members.append(data)
    return members


@router.post(
    "/v1/accounts/{account_id}/members/{identity}/accept",
    status_code=status.HTTP_200_OK,
    **domain_docs.ACCEPT_INVITE,
)
def accept_invite(
    account_id: str, identity: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """Invitee (authenticated as `{identity}`) flips `pending` -> `active`.

    Stamps `added_at`/`min_age_ms`/`eligible_at` at acceptance time -
    `min_age_ms` is read fresh from the account doc *now*, not from
    whatever was on the invite, per api-v2.md's "snapshot at accept time"
    behavior. 410 if the invite has expired; 404 if there's no pending
    invite for this identity on this account.
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)
    if caller_identity != identity:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="can only accept your own invitation"
        )

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account(db, account_id)

    member = _get_membership(db, account_id, identity)
    if not member or member.get("status") != "pending":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no pending invitation found")

    now_ms = int(time.time() * 1000)
    if now_ms > (member.get("invite_expires_at") or 0):
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="invitation has expired")

    # The domain lock again (§6.2): up to 7 days separate invite and accept,
    # and a claim can be verified inside them - the same reasoning as the race
    # guard below.
    require_assignment_allowed(
        db,
        identity=identity,
        target_account_id=account_id,
        actor=identity,
        extra_emails=token_email(claims),
        existing_member=member,
    )

    # Race guard per api-v2.md: "accept fails (409) if they somehow
    # acquired [a membership elsewhere] between invite and accept."
    existing = find_existing_membership(db, identity)
    if existing and existing.get("_account_id") != account_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="already has an active or pending membership on another billing account",
        )

    min_age_ms = account.get("member_min_age_ms")
    if min_age_ms is None:
        min_age_ms = DEFAULT_MEMBER_MIN_AGE_MS
    added_at = now_ms
    eligible_at = added_at + min_age_ms

    updates = {
        "status": "active",
        "added_at": added_at,
        "min_age_ms": min_age_ms,
        "eligible_at": eligible_at,
    }
    _member_ref(db, account_id, identity).update(updates)
    _dismiss_invite_notification(identity, account_id, member)
    member.update(updates)

    # A member joining a policy-bound account has to pick up `idp_bound`, or
    # the account's sign-in requirements silently do not apply to them - the
    # policy write that set the flag on everyone else happened before this
    # identity was a member. Best-effort by design; see `set_idp_bound`.
    if account_has_policy(db, account_id):
        set_idp_bound(db, identity, account_id=account_id, bound=True)

    return member


@router.get("/v1/invitations/me", status_code=status.HTTP_200_OK, **domain_docs.MY_INVITATION)
def my_invitation(claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """The caller's pending invite, if they have one, so Billing can offer it.

    Nothing else shows it: `GET /v1/accounts` lists active memberships only,
    so someone with a pending invite saw "no account" - and creating one, or
    joining their organisation, was refused because of the invite they could
    not see. Accepting is `POST .../members/{identity}/accept`; declining is
    `DELETE .../members/{identity}` as themselves.

    `blocked` is the domain lock's answer for accepting - the same check
    `accept_invite` makes, read-only and unaudited - so the page can say
    "decline it" rather than offer an Accept that can only fail. `expired`
    invites are returned too: an expired row still occupies the caller's one
    membership slot until it is declined.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    member = find_existing_membership(db, identity)
    if not member or member.get("status") != "pending":
        return {"invitation": None}
    account_id = member["_account_id"]
    account_snap = _account_ref(db, account_id).get()
    if not account_snap.exists:
        return {"invitation": None}

    blocked = None
    try:
        emails = domain_claims.identity_emails(db, identity)
        for email in token_email(claims):
            if email not in emails:
                emails.append(email)
        decision = domain_claims.check_assignment(db, emails, account_id, existing_member=member)
        if not decision.allowed:
            blocked = domain_claims.denial_body(decision)
    except Exception as exc:  # noqa: BLE001 - unknown here; accept decides
        logger.warning(f"my_invitation: lock check failed for {identity}: {exc}")

    expires_at = member.get("invite_expires_at")
    return {
        "invitation": {
            "identity": identity,
            "account_id": account_id,
            "account_name": (account_snap.to_dict() or {}).get("name") or account_id,
            "role": member.get("role"),
            "invited_by": member.get("invited_by"),
            "expires_at": expires_at,
            "expired": expires_at is not None and int(time.time() * 1000) > expires_at,
            "blocked": blocked,
        }
    }


def _service_accounts_contacted_by(db, account_id: str, identity: str) -> List[str]:
    """Service accounts on `account_id` that name `identity` as their contact.

    Reads authenticate.opteryx's `clients` collection directly. Both services
    are deployed into the same GCP project and share the "(default)" database -
    the same arrangement that lets authenticate.opteryx read `billing_accounts`
    for its own membership checks rather than calling back over HTTP - so this
    is a query, not a network hop that could fail open mid-removal.

    A contact grants nothing. It is there so a machine identity is never
    anonymous, which is exactly the property that removing its contact would
    quietly destroy: the bot keeps running, keeps billing, and stops having
    anyone attached to it.

    Fails CLOSED is not an option here either - a Firestore blip must not make
    an offboarding impossible - so on error this returns empty and the removal
    proceeds. authenticate.opteryx never trusts the block for that reason: a
    contact who is no longer a member reads as stale there, and the account's
    billing_admins answer in their place.
    """
    try:
        query = (
            db.collection("clients")
            .where("account_id", "==", account_id)
            .where("contact", "==", identity)
        )
        return sorted(
            doc.id
            for doc in query.stream()
            if (doc.to_dict() or {}).get("type") == "service_account"
        )
    except Exception as exc:
        logger.warning(
            "_service_accounts_contacted_by: query failed - account_id=%s identity=%s error=%s",
            account_id,
            identity,
            exc,
        )
        return []


@router.delete("/v1/accounts/{account_id}/members/{identity}", status_code=status.HTTP_200_OK)
def remove_member(
    account_id: str, identity: str, claims: Dict[str, Any] = Depends(require_bearer_token)
) -> dict:
    """Remove a member (also how an unaccepted invite gets withdrawn).

    Only billing_admins may remove *other* members. Self-removal (an
    identity removing itself, i.e. leaving the account) is allowed without
    the billing_admin check - api-v2.md is silent on this specifically, but
    it's a low-risk, clearly-reasonable capability (a member/admin should
    always be able to leave their own account).
    """
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account(db, account_id)

    target = _get_membership(db, account_id, identity)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="member not found")

    if target.get("role") == ROLE_SERVICE_ACCOUNT:
        # Not a person, so "leaving your own account" does not apply - and the
        # self-removal branch below deliberately skips the admin check, which
        # would otherwise be a service account's way to detach itself from the
        # bill it is running up. Detaching one goes through
        # /v1/accounts/{id}/service-accounts/{identity}, which is authorized
        # as a human action.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="use /v1/accounts/{account_id}/service-accounts/{identity} to remove a service account",
        )

    if caller_identity != identity:
        _require_billing_admin(db, account_id, caller_identity)

    # Removing someone who is still the contact for a machine identity would
    # leave that identity running, billing, and belonging to nobody. Reassign
    # first - the service accounts page takes any member of the account, so
    # this is one edit, not an escalation.
    #
    # Applies to self-removal too: leaving the account you are still
    # responsible for is the same hole, and the person leaving is the one who
    # knows who should take over.
    contacted = _service_accounts_contacted_by(db, account_id, identity)
    if contacted:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{identity} is the contact for {', '.join(contacted)} - "
                "reassign the contact before removing them"
            ),
        )

    _member_ref(db, account_id, identity).delete()
    if target.get("status") == "pending":  # declined, or withdrawn by an admin
        _dismiss_invite_notification(identity, account_id, target)

    # Clear the flag on the way out. Leaving it set on someone who is no
    # longer a member points them at a policy they are not subject to, and
    # since authenticate.opteryx denies when the flag is set but the policy cannot be
    # resolved, a stale flag is a denial waiting to happen.
    if target.get("status") == "active":
        set_idp_bound(db, identity, account_id=None, bound=False)

    return {"identity": identity, "account_id": account_id, "removed": True}


@router.patch("/v1/accounts/{account_id}/members/{identity}", status_code=status.HTTP_200_OK)
def update_member_role(
    account_id: str,
    identity: str,
    body: UpdateMemberRoleRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """`{role: "billing_admin"|"member"}`. Only billing_admins may change roles."""
    caller_identity, _ = extract_identity_and_scopes_from_claims(claims)

    if body.role not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"role must be one of {sorted(VALID_ROLES)}",
        )

    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account(db, account_id)
    _require_billing_admin(db, account_id, caller_identity)

    target = _get_membership(db, account_id, identity)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="member not found")

    if target.get("role") == ROLE_SERVICE_ACCOUNT:
        # `role` is what every check in this service reads to decide a machine
        # identity is not a person. Letting this route rewrite it would turn a
        # service account into a member - or a billing_admin - with one call.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="a service account's role cannot be changed",
        )

    _member_ref(db, account_id, identity).update({"role": body.role})
    target["role"] = body.role
    return target

"""Domain auto-join, and the lookup the sign-up UI asks first (DOM-8).

docs/design/domain-locking.md §6.1. A person whose confirmed address is in a
domain an account has verified, with `auto_join` on, is placed in that account
as an active `member` - by `POST /v1/domains/self-join` on their own token, or
by `POST /v1/accounts`, which joins rather than refuses (§6.1's second trigger;
see `try_domain_join`).

**What proves an address.** The access token carries no email, and nothing
records the OAuth provider's own verified flag, so the only proof is
register.opteryx's confirm-email link: `email_confirmed: true` on the identity
record (`domain_claims.confirmed_identity_emails`). The design's "`email_verified`
is mandatory" is enforced through that flag. The lock itself still counts
every recorded address (`identity_emails`); only placement needs proof.

**Not joinable** - the claim is `at_risk` (§5: auto-join stops at the first
missing record while the lock rides out the grace period), `auto_join` is off,
the role on the claim is anything but `member`, or the holding account is gone
- is the lock's ordinary 409 `domain_locked`: the person can neither join nor
create an account of their own, and needs an invite.

**Default workspaces** are granted `reader` over the whole workspace, and only
for a workspace whose namespace is billed to the holding account (§3.1's DOM-3
note: a claim naming another account's workspace must grant nothing). A name
that is missing, reserved or someone else's is skipped and audited
(`domain.workspace_skipped`); a deleted workspace must not break every new
hire's first sign-in. Grants are written after the member row, best-effort: a
failed grant is audited and the join still stands.
"""

from __future__ import annotations

import datetime
import threading
import time
import uuid
from collections import deque
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Query
from fastapi import Response
from fastapi import status
from google.api_core.exceptions import AlreadyExists
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

from app.routes.v1 import domain_docs
from app import domain_claims
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import find_existing_membership
from app.billing_accounts import new_domain_join_member_doc
from app.core import _get_firestore_client
from app.domain_claims import AssignmentDecision
from app.domain_claims import DomainDenialReason
from app.idp_policy import account_has_policy
from app.idp_policy import set_idp_bound
from app.models.policy import workspace_policy_pattern
from app.routes.v1.access import _audit_policy_change
from app.routes.v1.domain_lock import require_assignment_allowed
from app.workspaces import BILLING_ACCOUNT_PROPERTY
from app.workspaces import CATALOG_RESERVED_MARKER
from app.workspaces import read_catalog_properties

logger = get_logger()
router = APIRouter(tags=["Domains"])

JOIN_ROLE = "member"
DEFAULT_WORKSPACE_ROLE = "reader"
EMAIL_NOT_CONFIRMED = "email_not_confirmed"
# For a decision built with no target account: the auto-join paths ask "is
# this person locked, and to whom" before they know where they will land.
_NO_TARGET = ""


def _clients_db():
    return _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))


def _catalogs_db():
    return _get_firestore_client(database=get_config("FIRESTORE_DATABASE", "catalogs"))


def _refuse(
    decision: AssignmentDecision, *, actor: str, identity: str, target: str
) -> HTTPException:
    domain_claims.audit_assignment(
        decision, actor=actor, identity=identity, target_account_id=target
    )
    body = domain_claims.denial_body(decision)
    code = (
        status.HTTP_504_GATEWAY_TIMEOUT
        if decision.reason == DomainDenialReason.CLAIM_UNAVAILABLE
        else status.HTTP_409_CONFLICT
    )
    return HTTPException(status_code=code, detail=body)


def _domain_of(address: str) -> str:
    return address.partition("@")[2]


def _proven(db, identity: str, holder: str, lock_domain: str) -> bool:
    """Has `identity` confirmed an address that THIS lock covers?"""
    for raw in domain_claims.confirmed_identity_emails(db, identity):
        try:
            address = domain_claims.normalize_email(raw)
        except ValueError:
            continue
        lock = domain_claims.find_lock(db, _domain_of(address))
        if (
            lock is not None
            and lock.holder == holder
            and lock.domain == lock_domain
            and not domain_claims._guest_listed(address, lock.claim)
        ):
            return True
    return False


def _grant_default_workspaces(identity: str, holder: str, domain: str, names: list) -> list[str]:
    actor = f"domain:{domain}"
    granted: list[str] = []
    for name in names or []:
        reason = None
        try:
            props = read_catalog_properties(name)
        except Exception as exc:  # noqa: BLE001 - one unreadable workspace must not undo the join
            logger.error(f"domain_join: properties unreadable for {name!r}: {exc}")
            props, reason = None, "unreadable"
        if reason is None:
            if props is None:
                reason = "missing"
            elif props.get(CATALOG_RESERVED_MARKER) or props.get("deleted-at-ms") is not None:
                reason = "unavailable"
            elif props.get(BILLING_ACCOUNT_PROPERTY) != holder:
                # A claim naming another account's workspace grants nothing.
                reason = "not_this_accounts_workspace"
        if reason is None:
            try:
                pattern = workspace_policy_pattern(name)
                access = _catalogs_db().collection(name).document("$policies").collection("access")
                now = datetime.datetime.now(datetime.timezone.utc)
                policy_id = uuid.uuid4().hex
                access.document(policy_id).set(
                    {
                        "principal": identity,
                        "role": DEFAULT_WORKSPACE_ROLE,
                        "pattern": pattern,
                        "created_at": now,
                        "updated_at": now,
                        "updated_by": actor,
                    }
                )
            except Exception as exc:  # noqa: BLE001 - a failed grant must not undo the join
                logger.error(f"domain_join: grant on {name!r} failed for {identity}: {exc}")
                reason = "grant_failed"
            else:
                _audit_policy_change(
                    "policy.created",
                    actor=actor,
                    workspace=name,
                    policy_id=policy_id,
                    principal=identity,
                    role=DEFAULT_WORKSPACE_ROLE,
                    pattern=pattern,
                )
                granted.append(name)
                continue
        logger.audit(
            {
                "event": "domain.workspace_skipped",
                "actor": actor,
                "identity": identity,
                "account_id": holder,
                "domain": domain,
                "workspace": name,
                "reason": reason,
                "timestamp": int(time.time()),
            }
        )
    return granted


def try_domain_join(
    db, identity: str, *, actor: str, target_account_id: str = _NO_TARGET
) -> Optional[dict]:
    """Join `identity` to the account that holds their domain, if one does.

    Returns None if no lock applies - the caller carries on as it would have.
    Returns `{account_id, role, workspaces, domain}` if they were joined.
    Raises HTTPException for everything in between: locked but not joinable
    (409 `domain_locked`), locked but no confirmed address in the domain (403
    `email_not_confirmed`), conflicting claims or an unusable email (409), any
    read failure (504), already a member somewhere (409). Every refusal is
    audited as `domain.assignment_blocked`.

    `target_account_id` is only for the audit trail: `create_account` passes
    the id of the account it would otherwise have created.
    """
    try:
        emails = domain_claims.identity_emails(db, identity)
    except Exception as exc:  # unreadable is a denial, never a pass
        logger.error(f"domain_join: emails unreadable for {identity}: {exc}")
        raise _refuse(
            AssignmentDecision(allowed=False, reason=DomainDenialReason.CLAIM_UNAVAILABLE),
            actor=actor,
            identity=identity,
            target=target_account_id,
        ) from exc

    decision = domain_claims.check_assignment(db, emails, _NO_TARGET)
    if decision.allowed:
        return None  # no lock applies (or every locked address is a guest)
    if decision.reason != DomainDenialReason.DOMAIN_LOCKED:
        raise _refuse(decision, actor=actor, identity=identity, target=target_account_id)

    holder = decision.holding_account_id
    claim = decision.claim or {}
    lock_domain = decision.detail["domain"]

    joinable = (
        domain_claims.claim_status(claim) == "verified"  # at_risk suspends auto-join (§5)
        and claim.get("auto_join") is True
        and claim.get("default_role", JOIN_ROLE) == JOIN_ROLE
    )
    if claim.get("default_role", JOIN_ROLE) != JOIN_ROLE:
        logger.error(
            f"domain_join: claim {lock_domain} on {holder} has default_role "
            f"{claim.get('default_role')!r}; refusing to auto-join with it"
        )
    account_snap = _account_ref(db, holder).get() if joinable else None
    if not joinable or not account_snap.exists:
        raise _refuse(decision, actor=actor, identity=identity, target=target_account_id)

    try:
        proven = _proven(db, identity, holder, lock_domain)
    except Exception as exc:
        logger.error(f"domain_join: confirmation unreadable for {identity}: {exc}")
        raise _refuse(
            AssignmentDecision(allowed=False, reason=DomainDenialReason.CLAIM_UNAVAILABLE),
            actor=actor,
            identity=identity,
            target=target_account_id,
        ) from exc
    if not proven:
        domain_claims.audit_assignment(
            AssignmentDecision(
                allowed=False,
                reason=EMAIL_NOT_CONFIRMED,
                holding_account_id=holder,
                detail={"domain": lock_domain},
            ),
            actor=actor,
            identity=identity,
            target_account_id=target_account_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": EMAIL_NOT_CONFIRMED,
                "message": (
                    f"Accounts for {lock_domain} join your organisation automatically "
                    "once your email address is confirmed. Confirm it from the link we "
                    "sent, then try again."
                ),
            },
        )

    existing = find_existing_membership(db, identity)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="already has an active or pending membership on a billing account",
        )

    # The lock's own question, asked of the account they are about to join -
    # an allow, but through the one helper every membership write calls.
    require_assignment_allowed(db, identity=identity, target_account_id=holder, actor=actor)

    account = account_snap.to_dict() or {}
    min_age_ms = account.get("member_min_age_ms")
    if min_age_ms is None:
        min_age_ms = DEFAULT_MEMBER_MIN_AGE_MS
    doc = new_domain_join_member_doc(identity, lock_domain, min_age_ms)
    try:
        # `create`: two concurrent joins write one row (§8.6), and a row that
        # appeared since the check above is never overwritten.
        _member_ref(db, holder, identity).create(doc)
    except AlreadyExists as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="already has an active or pending membership on a billing account",
        ) from exc

    # Same as accept_invite: a member of a policy-bound account must carry
    # `idp_bound`, or the account's sign-in rules silently skip them.
    if account_has_policy(db, holder):
        set_idp_bound(db, identity, account_id=holder, bound=True)

    workspaces = _grant_default_workspaces(
        identity, holder, lock_domain, claim.get("default_workspaces") or []
    )
    logger.audit(
        {
            "event": "domain.auto_joined",
            "actor": actor,
            "identity": identity,
            "account_id": holder,
            "domain": lock_domain,
            "role": JOIN_ROLE,
            "workspaces": workspaces,
            "timestamp": int(time.time()),
        }
    )
    return {
        "account_id": holder,
        "role": JOIN_ROLE,
        "workspaces": workspaces,
        "domain": lock_domain,
    }


@router.post("/v1/domains/self-join", status_code=status.HTTP_200_OK, **domain_docs.SELF_JOIN)
def self_join(response: Response, claims: Dict[str, Any] = Depends(require_bearer_token)):
    """Join the account that has verified your email's domain, if it auto-joins.

    No body: the token is the input. 200 with `{account_id, role, workspaces}`
    when joined; 204 when no organisation manages your domain; 403
    `email_not_confirmed`; 409 `domain_locked` (managed, but you need an
    invite); 409 if you already belong to a billing account.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _clients_db()
    joined = try_domain_join(db, identity, actor=identity)
    if joined is None:
        response.status_code = status.HTTP_204_NO_CONTENT
        return None
    return {k: joined[k] for k in ("account_id", "role", "workspaces")}


# --------------------------------------------------------------------------
# Where the caller stands
# --------------------------------------------------------------------------

# `GET /v1/domains/me`'s `state`, in the order a person meets them.
MY_UNMANAGED = "unmanaged"  # no organisation manages any of your addresses
MY_INVITE_ONLY = "invite_only"  # managed, but joining is by invite (or paused)
MY_CONFIRM_EMAIL = "confirm_email"  # would join, once `email` is confirmed
MY_JOINABLE = "joinable"  # self-join would join you now
MY_CONFLICTING = "conflicting_claims"  # two organisations claim your addresses
MY_EMAIL_UNUSABLE = "email_unusable"  # no address on record to decide by


def _address_to_confirm(db, identity: str, holder: str, lock_domain: str) -> Optional[str]:
    """One of the caller's unconfirmed addresses that THIS lock covers - the one
    to send a confirmation link to. None if there is none."""
    for data in domain_claims._identity_records(db, identity):
        raw = data.get("email")
        if not raw or data.get("email_confirmed") is True:
            continue
        try:
            address = domain_claims.normalize_email(raw)
        except ValueError:
            continue
        lock = domain_claims.find_lock(db, _domain_of(address))
        if (
            lock is not None
            and lock.holder == holder
            and lock.domain == lock_domain
            and not domain_claims._guest_listed(address, lock.claim)
        ):
            return raw
    return None


@router.get("/v1/domains/me", status_code=status.HTTP_200_OK, **domain_docs.MY_DOMAIN)
def my_domain(claims: Dict[str, Any] = Depends(require_bearer_token)) -> dict:
    """What domain locking means for the caller, so the web app can say it.

    For the account-less screen: "your organisation manages acme.com - join
    it", "confirm alice@acme.com first", or "ask its admins for an invite".
    About the caller's own addresses only, so it answers nothing `lookup`
    refuses to: never the holding account, and `email` is one of the caller's
    own. Reads only; `POST /v1/domains/self-join` is what joins.

    `{state, domain, email, contact, member, same_account}`: `state` is one of
    the `MY_*` values; `domain` the managed domain; `email` an unconfirmed
    address of yours in it, for `confirm_email`; `contact` the claim's
    `contact_hint`; `member` whether you already belong to a billing account,
    `same_account` whether it is the one holding the domain.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _clients_db()
    out = {
        "state": MY_UNMANAGED,
        "domain": None,
        "email": None,
        "contact": None,
        "member": False,
        "same_account": False,
    }
    try:
        emails = domain_claims.identity_emails(db, identity)
        decision = domain_claims.check_assignment(db, emails, _NO_TARGET)
        own = find_existing_membership(db, identity)
        out["member"] = own is not None
        if decision.allowed:
            return out
        if decision.reason == DomainDenialReason.CONFLICTING_CLAIMS:
            out["state"] = MY_CONFLICTING
            return out
        if decision.reason == DomainDenialReason.EMAIL_UNUSABLE:
            out["state"] = MY_EMAIL_UNUSABLE
            return out
        if decision.reason != DomainDenialReason.DOMAIN_LOCKED:
            raise RuntimeError(f"lock decision unavailable: {decision.reason}")

        holder = decision.holding_account_id
        claim = decision.claim or {}
        lock_domain = decision.detail["domain"]
        out["domain"] = lock_domain
        out["contact"] = claim.get("contact_hint")
        out["same_account"] = bool(own) and own.get("_account_id") == holder
        joinable = (
            domain_claims.claim_status(claim) == "verified"
            and claim.get("auto_join") is True
            and claim.get("default_role", JOIN_ROLE) == JOIN_ROLE
            and _account_ref(db, holder).get().exists
        )
        if not joinable:
            out["state"] = MY_INVITE_ONLY
        elif _proven(db, identity, holder, lock_domain):
            out["state"] = MY_JOINABLE
        else:
            out["state"] = MY_CONFIRM_EMAIL
            out["email"] = _address_to_confirm(db, identity, holder, lock_domain)
        return out
    except Exception as exc:
        logger.error(f"domain_join.me: read failed for {identity}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=domain_claims.denial_body(
                AssignmentDecision(allowed=False, reason=DomainDenialReason.CLAIM_UNAVAILABLE)
            ),
        ) from exc


# --------------------------------------------------------------------------
# Lookup
# --------------------------------------------------------------------------

# In-process and per instance, like workspace_catalog's connection-test cap: a
# brake on scripted enumeration from one identity, not a quota.
LOOKUP_RATE_LIMIT = 30
LOOKUP_RATE_WINDOW_SECONDS = 60
_lookup_lock = threading.Lock()
_lookup_calls: Dict[str, deque] = {}


def _check_lookup_rate(identity: str) -> None:
    now = time.monotonic()
    with _lookup_lock:
        calls = _lookup_calls.setdefault(identity, deque())
        while calls and now - calls[0] > LOOKUP_RATE_WINDOW_SECONDS:
            calls.popleft()
        if len(calls) >= LOOKUP_RATE_LIMIT:
            retry_after = int(LOOKUP_RATE_WINDOW_SECONDS - (now - calls[0])) + 1
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="too many lookups; try again shortly",
                headers={"Retry-After": str(retry_after)},
            )
        calls.append(now)
        if len(_lookup_calls) > 1024:
            for key in [k for k, v in _lookup_calls.items() if not v]:
                _lookup_calls.pop(key, None)


@router.get("/v1/domains/lookup", status_code=status.HTTP_200_OK, **domain_docs.LOOKUP_DOMAIN)
def lookup_domain(
    email: str = Query(..., max_length=254),
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Is this address's domain managed by an organisation? (§10)

    For the sign-up and invite forms, so they can say "your organisation
    manages this domain" before a 409. Booleans only - never the holding
    account: `locked`, whether a join would happen (`auto_join`: auto-join on
    and not at risk), and whether the holder is the caller's own account
    (`same_account`). A guest-listed address is not locked. Rate-limited per
    identity.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    _check_lookup_rate(identity)
    try:
        address = domain_claims.normalize_email(email)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="not an email address"
        ) from exc
    db = _clients_db()
    try:
        lock = domain_claims.find_lock(db, _domain_of(address))
        own = find_existing_membership(db, identity)
    except Exception as exc:
        logger.error(f"domain_join.lookup: read failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=domain_claims.denial_body(
                AssignmentDecision(allowed=False, reason=DomainDenialReason.CLAIM_UNAVAILABLE)
            ),
        ) from exc
    if lock is None or domain_claims._guest_listed(address, lock.claim):
        return {"locked": False, "auto_join": False, "same_account": False}
    return {
        "locked": True,
        "auto_join": domain_claims.claim_status(lock.claim) == "verified"
        and lock.claim.get("auto_join") is True,
        "same_account": bool(own) and own.get("_account_id") == lock.holder,
    }

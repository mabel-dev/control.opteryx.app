"""`/v1/accounts/{account_id}/idp-policy` - an account's sign-in requirements.

The management surface for the control described in
authenticate.opteryx's `docs/design/idp-policy.md` §8. Enforcement lives in
authenticate.opteryx at token mint; this service owns the policy document and
who is allowed to change it.

Follows `app/routes/v1/accounts.py`'s conventions: `Depends(require_bearer_token)`,
`_get_firestore_client()` called inside each handler so tests can monkeypatch
it, plain dict returns, Pydantic models for request bodies only.

The write path carries four guards that are the difference between a feature
and an outage - see `_check_write_safety`. They are not belt-and-braces: the
whole point of this policy is to refuse sign-ins, and an operator who
misconfigures it locks their own organisation out of the product.
"""

import time
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Query
from fastapi import status
from pydantic import BaseModel
from pydantic import Field

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.billing_accounts import _members_collection
from app.core import _get_firestore_client
from opteryx_shared_services.config import get_config
from app.idp_policy import IDP_POLICY_FIELD
from app.idp_policy import METHOD_OAUTH
from app.idp_policy import AuthContext
from app.idp_policy import evaluate
from app.idp_policy import propagate_idp_bound
from app.idp_policy import normalize_policy
from app.idp_policy import preview as preview_policy
from app.idp_policy import validate_policy
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["IDP Policy"])

# How recently the caller must have signed in interactively to change the
# policy. A stale browser session is fine for reading; changing the rule that
# governs sign-in should be a deliberate, freshly-authenticated act.
MAX_ADMIN_AUTH_AGE_SECONDS = 3600

# The highest `version` this account's policy has had, kept when the policy is
# deleted. Starting again from 1 would let sessions begun under the old version 1
# pass for sessions begun under the new one.
LAST_VERSION_FIELD = "idp_policy_last_version"


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class MicrosoftPolicy(BaseModel):
    tenants: List[str] = Field(default_factory=list)
    allow_personal_accounts: bool = False


class GooglePolicy(BaseModel):
    hosted_domains: List[str] = Field(default_factory=list)


class MachineCredentialsPolicy(BaseModel):
    allowed: bool = True
    max_ttl_days: Optional[int] = None
    billing_admin_only: bool = False


class IdpPolicyRequest(BaseModel):
    """A whole-document replace. `version` is assigned by the server."""

    enforced: bool = False
    providers: List[str] = Field(default_factory=list)
    microsoft: MicrosoftPolicy = Field(default_factory=MicrosoftPolicy)
    google: GooglePolicy = Field(default_factory=GooglePolicy)
    allow_password_auth: bool = True
    machine_credentials: MachineCredentialsPolicy = Field(
        default_factory=MachineCredentialsPolicy
    )
    require_mfa: bool = False
    max_auth_age_hours: Optional[int] = None
    max_session_hours: Optional[int] = None
    email_domains: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Auth helpers (same shape as accounts.py/members.py - kept local to match
# this repo's per-route-module convention)
# ---------------------------------------------------------------------------


def _get_account_or_404(db, account_id: str) -> dict:
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="account not found")
    return snap.to_dict() or {}


def _require_active_member(db, account_id: str, identity: str) -> dict:
    """404 rather than 403, matching accounts.py: an account someone else
    belongs to should not be distinguishable from one that does not exist."""
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="account not found")
    return data


def _require_billing_admin(db, account_id: str, identity: str) -> dict:
    member = _require_active_member(db, account_id, identity)
    if member.get("role") != "billing_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="billing_admin role required"
        )
    return member


def _context_from_claims(claims: Dict[str, Any], members: list[dict]) -> AuthContext:
    """Reconstruct how *this* caller authenticated, from their access token.

    authenticate.opteryx stamps these claims at mint. A token minted before
    that existed carries none of them, which surfaces as
    `AuthContext.unknown()` - and therefore as a refusal to change the policy,
    which is the safe direction: the alternative is letting an unattributable
    session rewrite the sign-in rules.

    Tokens carry no email, so it comes from the caller's own entry in `members`.
    """
    method = claims.get("auth_method")
    if not method:
        return AuthContext.unknown()
    last_auth = next(
        (m.get("last_auth") for m in members if m.get("identity") == claims.get("sub")), None
    )
    amr = claims.get("amr") or ()
    if isinstance(amr, str):
        amr = (amr,)
    return AuthContext(
        method=method,
        provider=claims.get("idp") or claims.get("provider"),
        tenant=claims.get("idp_tenant"),
        subject=claims.get("idp_subject"),
        email=claims.get("email") or (last_auth or {}).get("email"),
        amr=tuple(amr),
        auth_time=claims.get("auth_time"),
        policy_version=claims.get("idp_policy_version"),
    )


def _list_members(db, account_id: str) -> list[dict]:
    """The account's active members, each with how they last signed in.

    `last_auth` is authenticate.opteryx's, on the person's `clients` record.
    Pending invites are left out: someone who has not joined cannot be the
    billing admin who survives a policy.
    """
    members: list[dict] = []
    for snap in _members_collection(db, account_id).stream():
        data = snap.to_dict() or {}
        if data.get("status") != "active":
            continue
        data.setdefault("identity", snap.id)
        record = db.collection("clients").document(data["identity"]).get()
        data["last_auth"] = (record.to_dict() or {}).get("last_auth") if record.exists else None
        members.append(data)
    return members


def _check_write_safety(
    *,
    candidate: dict,
    caller_identity: str,
    caller_ctx: AuthContext,
    members: list[dict],
    force: bool,
) -> dict:
    """The four guards on changing a policy. Returns a preview payload.

    1. **Fresh interactive session.** A machine credential must not be able to
       enable or disable a tenant lock - that inverts the control, since
       constraining machine credentials is part of what the policy is for.
    2. **Self-lockout.** If the new policy would deny the caller's own current
       session, refuse with 409 and hand back the preview. `force=true` is
       honoured, because an admin migrating to a new tenant may legitimately
       need to lock themselves out - but never silently.
    3. **Never zero admins.** If no billing_admin with a known assertion would
       survive, refuse unconditionally. `force` does not apply: this is the
       state from which nobody can undo the mistake.
    4. **Unverified domains** are a warning, not a refusal - the registration
       -side protection is simply inert until verification completes.
    """
    if caller_ctx.method != METHOD_OAUTH:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "changing sign-in requirements needs a recent interactive sign-in; "
                "machine credentials cannot change this policy"
            ),
        )
    if caller_ctx.auth_time is None or (
        int(time.time()) - caller_ctx.auth_time > MAX_ADMIN_AUTH_AGE_SECONDS
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="please sign in again before changing sign-in requirements",
        )

    result = preview_policy(candidate, members)

    enforced_candidate = {**candidate, "enforced": True}
    caller_decision = evaluate(enforced_candidate, caller_ctx)
    result["would_lock_out_caller"] = caller_decision.denied
    if caller_decision.denied:
        result["caller_reason"] = caller_decision.reason

    surviving_admins = [
        entry
        for entry in result["allowed"]
        if entry.get("role") == "billing_admin"
    ]
    if not surviving_admins:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "no_surviving_billing_admin",
                "message": (
                    "this policy would leave the account with no billing_admin able "
                    "to sign in, and nobody could undo it"
                ),
                "preview": result,
            },
        )

    if caller_decision.denied and not force:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "would_lock_out_caller",
                "message": (
                    "this policy would deny your own current sign-in; "
                    "retry with ?force=true if that is intended"
                ),
                "reason": caller_decision.reason,
                "preview": result,
            },
        )

    warnings: list[str] = []
    unverified = [d for d in (candidate.get("email_domains") or [])]
    if unverified:
        warnings.append(
            "email_domains are only enforced at sign-up for domains that have been "
            "verified; unverified domains are recorded but inert"
        )
    if candidate.get("enforced"):
        warnings.append(
            "everyone on this account, including you, will have to sign in again within "
            "a few minutes"
        )
    if candidate.get("providers") and candidate["machine_credentials"]["allowed"]:
        warnings.append(
            "access tokens and client secrets still work whichever provider you require, "
            "including as a Studio username and password; set "
            "machine_credentials.allowed to false to refuse them"
        )
    result["warnings"] = warnings
    return result


def _audit_policy_write(event: str, *, actor: str, account_id: str, before, after) -> None:
    """Mirrors `_audit_policy_change` in `app/routes/v1/access.py` so access
    grants and sign-in requirements land in one audit stream with one shape."""
    logger.audit(
        {
            "event": event,
            "actor": actor,
            "account_id": account_id,
            "previous": before,
            "current": after,
            "timestamp": int(time.time()),
        }
    )


def _policy_out(policy: Optional[dict]) -> dict:
    normalized = normalize_policy(policy)
    return {"idp_policy": normalized, "configured": normalized is not None}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@router.get("/v1/accounts/{account_id}/idp-policy", status_code=status.HTTP_200_OK)
def get_idp_policy(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Read the account's sign-in requirements.

    Any active member may read: knowing the rules you must satisfy to sign in
    is not privileged, and hiding them from members only produces support
    tickets. Changing them is billing_admin-only.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_active_member(db, account_id, identity)
    return _policy_out(account.get(IDP_POLICY_FIELD))


@router.put("/v1/accounts/{account_id}/idp-policy", status_code=status.HTTP_200_OK)
def put_idp_policy(
    account_id: str,
    body: IdpPolicyRequest,
    force: bool = Query(False, description="Proceed even if this would deny your own sign-in"),
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Replace the account's sign-in requirements.

    Whole-document replace, not a patch: a policy that refuses sign-ins should
    be read in full at the point of change, not assembled from a diff against
    something the operator may not have looked at.

    `version` is bumped on every write. A refresh session issued under a lower
    version is refused at mint and sent back through interactive sign-in, so
    tightening a policy cannot be outlived by sessions that predate it.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    candidate = body.model_dump()
    problems = validate_policy(candidate)
    if problems:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "invalid_policy", "problems": problems},
        )

    existing = account.get(IDP_POLICY_FIELD) or {}
    last_version = max(
        int(existing.get("version") or 0), int(account.get(LAST_VERSION_FIELD) or 0)
    )
    candidate["version"] = last_version + 1

    members = _list_members(db, account_id)
    result = _check_write_safety(
        candidate=candidate,
        caller_identity=identity,
        caller_ctx=_context_from_claims(claims, members),
        members=members,
        force=force,
    )

    _account_ref(db, account_id).update(
        {IDP_POLICY_FIELD: candidate, LAST_VERSION_FIELD: candidate["version"]}
    )
    propagate_idp_bound(db, account_id, bound=True)
    _audit_policy_write(
        "idp_policy.updated" if existing else "idp_policy.created",
        actor=identity,
        account_id=account_id,
        before=normalize_policy(existing) if existing else None,
        after=normalize_policy(candidate),
    )

    return {**_policy_out(candidate), "preview": result}


@router.delete("/v1/accounts/{account_id}/idp-policy", status_code=status.HTTP_200_OK)
def delete_idp_policy(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Remove the account's sign-in requirements entirely.

    Deliberately unguarded, unlike the write path: removing a restriction can
    only widen who may sign in, so it cannot lock anybody out. It still needs
    a fresh interactive session, because turning the control *off* is exactly
    what an attacker holding a stale machine credential would want to do.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    account = _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    ctx = _context_from_claims(claims, [])
    if ctx.method != METHOD_OAUTH or ctx.auth_time is None or (
        int(time.time()) - ctx.auth_time > MAX_ADMIN_AUTH_AGE_SECONDS
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="please sign in again before changing sign-in requirements",
        )

    existing = account.get(IDP_POLICY_FIELD)
    if not existing:
        return {"idp_policy": None, "configured": False}

    _account_ref(db, account_id).update({IDP_POLICY_FIELD: None})
    propagate_idp_bound(db, account_id, bound=False)
    _audit_policy_write(
        "idp_policy.deleted",
        actor=identity,
        account_id=account_id,
        before=normalize_policy(existing),
        after=None,
    )
    return {"idp_policy": None, "configured": False}


@router.post("/v1/accounts/{account_id}/idp-policy/preview", status_code=status.HTTP_200_OK)
def preview_idp_policy(
    account_id: str,
    body: IdpPolicyRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Report who a candidate policy would admit, writing nothing.

    This is what makes enabling a policy something other than a blind
    lockout - an admin needs to see the three contractors who sign in with
    Google *before* they hear about it from a support ticket. The UI calls
    this on every change and blocks the save button on its result.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    candidate = body.model_dump()
    problems = validate_policy(candidate)
    members = _list_members(db, account_id)
    result = preview_policy(candidate, members)

    caller_decision = evaluate(
        {**candidate, "enforced": True}, _context_from_claims(claims, members)
    )
    result["would_lock_out_caller"] = caller_decision.denied
    if caller_decision.denied:
        result["caller_reason"] = caller_decision.reason
    result["problems"] = problems
    return result


@router.get("/v1/accounts/{account_id}/idp-policy/denials", status_code=status.HTTP_200_OK)
def list_denials(
    account_id: str,
    limit: int = Query(50, ge=1, le=500),
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Recent sign-ins this account's policy refused.

    Without this, a customer's admin cannot answer "why can't Bob sign in" and
    every denial becomes a support request that needs someone to read our
    logs. It is the endpoint most likely to be dropped for time and the one
    that most determines whether the feature is operable.

    authenticate.opteryx writes them to the account's `idp_denials`
    subcollection as it refuses a token, one per cause per hour. A sign-in
    refused because the policy could not be read is not among them.
    Returns an empty list rather than 404 when nothing has been recorded - "no
    denials" is the normal, healthy state and must not read as an error.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    try:
        snaps = list(
            _account_ref(db, account_id)
            .collection("idp_denials")
            .order_by("timestamp", direction="DESCENDING")
            .limit(limit)
            .stream()
        )
    except Exception as exc:
        logger.exception(f"list_denials: failed to read denials for account={account_id}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        ) from exc

    denials = []
    for snap in snaps:
        data = snap.to_dict() or {}
        denials.append(
            {
                "timestamp": data.get("timestamp"),
                "identity": data.get("identity"),
                "reason": data.get("reason"),
                "method": data.get("method"),
                "provider": data.get("provider"),
                "tenant": data.get("tenant"),
                "policy_version": data.get("policy_version"),
                "enforced": data.get("event") != "idp_policy.would_deny",
            }
        )
    return {"denials": denials, "count": len(denials)}

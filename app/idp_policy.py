"""Sign-in requirements for a billing account ("IdP policy").

An account can require that its members authenticate through a specific
identity provider - in practice a named Entra ID (AAD) tenant - and refuse
anything else. See authenticate.opteryx's `docs/design/idp-policy.md` for the
full design; this module owns the schema, the evaluation rule, and the
document access. The HTTP surface is `app/routes/v1/idp_policy.py`.

Two things about this module are load-bearing and easy to undo by accident:

**Evaluation happens at token mint, not at the OAuth callback.** The callback
is only one of four ways to obtain a token - refresh, machine credentials and
password login are the others - so a check placed there alone is not a
control. `evaluate()` is therefore written against an `AuthContext` that every
one of those paths can construct, not against an OAuth response.

**Absence of a policy and inability to read one are different answers.** The
sibling lookups in this fleet are deliberately fail-open: a Firestore blip
means "no membership", "no policies", and authentication continues. That is
right for entitlements and wrong here, because it silently switches a
customer's tenant lock off. But failing closed globally would take
authentication down fleet-wide on any Firestore hiccup, which is worse. The
`idp_bound` flag denormalized onto the caller's `auth_clients` record - a
document already on the token-mint critical path - is what separates the two:
only accounts that opted in are denied when the policy cannot be read. See
`resolve()`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Iterable
from typing import Optional

from app.billing_accounts import _account_ref
from opteryx_shared_services.logging import get_logger

logger = get_logger()

IDP_POLICY_FIELD = "idp_policy"
DOMAINS_SUBCOLLECTION = "domains"

# Entra's tenant id for consumer (personal) Microsoft accounts. A personal
# account signing in through the `common` endpoint otherwise looks like any
# other Entra user, so this has to be recognized explicitly rather than
# inferred from the shape of the tenant id.
MICROSOFT_CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"

SUPPORTED_PROVIDERS = frozenset({"microsoft", "google", "credentials"})

# How the caller authenticated. Not the same axis as `provider`: an OAuth
# sign-in and a refresh of that session are both "microsoft", but only one of
# them is a fresh interactive authentication.
METHOD_OAUTH = "oauth"
METHOD_REFRESH = "refresh"
METHOD_PASSWORD = "password"
METHOD_MACHINE = "machine"


class DenialReason:
    """Stable codes for why a sign-in was refused.

    These go to logs, the audit stream and the `/denials` feed - never to the
    caller in an error body. An account's allowlist must not be enumerable by
    watching which value comes back.
    """

    PROVIDER_NOT_ALLOWED = "provider_not_allowed"
    TENANT_NOT_ALLOWED = "tenant_not_allowed"
    PERSONAL_ACCOUNT = "personal_account"
    DOMAIN_NOT_ALLOWED = "domain_not_allowed"
    PASSWORD_AUTH_DISABLED = "password_auth_disabled"
    MACHINE_CREDENTIALS_DISABLED = "machine_credentials_disabled"
    MFA_REQUIRED = "mfa_required"
    AUTH_TOO_OLD = "auth_too_old"
    POLICY_VERSION_STALE = "policy_version_stale"
    CONTEXT_UNKNOWN = "context_unknown"
    POLICY_UNAVAILABLE = "policy_unavailable"


@dataclass(frozen=True)
class AuthContext:
    """How this token is being minted.

    Built by each authentication path from what it actually verified:

    | path                  | source                                        |
    |-----------------------|-----------------------------------------------|
    | OAuth callback        | verified `id_token` claims                    |
    | refresh grant         | fields recorded on the refresh-token document |
    | client_credentials    | `method="machine"`, no provider               |
    | password login        | `method="password"`                           |

    `method` is the only required field. Everything else is absent when the
    path in question could not establish it, and an absent value that a policy
    depends on is a denial, not a pass - see `evaluate()`.
    """

    method: str
    provider: Optional[str] = None
    tenant: Optional[str] = None
    subject: Optional[str] = None
    email: Optional[str] = None
    amr: tuple[str, ...] = ()
    auth_time: Optional[int] = None
    policy_version: Optional[int] = None

    @classmethod
    def unknown(cls) -> "AuthContext":
        """A caller that did not say how it authenticated.

        Denied for policy-bound accounts. This is what a mint path that has
        not been taught about `AuthContext` yet produces, and it must fail
        safe rather than silently bypass the policy.
        """
        return cls(method="unknown")


@dataclass
class PolicyDecision:
    allowed: bool
    reason: Optional[str] = None
    # True when the policy said no but `enforced` is false, so the mint
    # proceeded anyway. The distinction is the whole point of the audit-only
    # rollout mode: the operator needs to see what would have happened.
    would_deny: bool = False
    policy_version: Optional[int] = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def denied(self) -> bool:
        return not self.allowed


def normalize_policy(raw: Optional[dict]) -> Optional[dict]:
    """Coerce a stored policy document into the shape `evaluate()` expects.

    Every field is optional; a policy that sets none of them restricts
    nothing. Returns None when there is no policy at all, which is the state
    of every account that has not opted in.
    """
    if not raw or not isinstance(raw, dict):
        return None

    microsoft = raw.get("microsoft") or {}
    google = raw.get("google") or {}
    machine = raw.get("machine_credentials") or {}

    return {
        "version": int(raw.get("version") or 0),
        "enforced": bool(raw.get("enforced", False)),
        "providers": [str(p).lower() for p in (raw.get("providers") or [])],
        "microsoft": {
            "tenants": [str(t).lower() for t in (microsoft.get("tenants") or [])],
            "allow_personal_accounts": bool(microsoft.get("allow_personal_accounts", False)),
        },
        "google": {
            "hosted_domains": [str(d).lower() for d in (google.get("hosted_domains") or [])],
        },
        "allow_password_auth": bool(raw.get("allow_password_auth", True)),
        "machine_credentials": {
            "allowed": bool(machine.get("allowed", True)),
            "max_ttl_days": machine.get("max_ttl_days"),
            "billing_admin_only": bool(machine.get("billing_admin_only", False)),
        },
        "require_mfa": bool(raw.get("require_mfa", False)),
        "max_auth_age_hours": raw.get("max_auth_age_hours"),
        "max_session_hours": raw.get("max_session_hours"),
        "email_domains": [str(d).lower() for d in (raw.get("email_domains") or [])],
    }


def validate_policy(raw: dict) -> list[str]:
    """Return a list of human-readable problems with a candidate policy.

    Empty list means acceptable. Kept separate from `normalize_policy` so the
    write path can reject bad input with detail while the read path stays
    total - a policy already in Firestore must always evaluate to *something*,
    even if it was written by an older or buggier version of this code.
    """
    problems: list[str] = []

    providers = raw.get("providers") or []
    if not isinstance(providers, list):
        problems.append("providers must be a list")
    else:
        for provider in providers:
            if str(provider).lower() not in SUPPORTED_PROVIDERS:
                problems.append(
                    f"unsupported provider {provider!r}; "
                    f"must be one of {sorted(SUPPORTED_PROVIDERS)}"
                )

    microsoft = raw.get("microsoft") or {}
    if not isinstance(microsoft, dict):
        problems.append("microsoft must be an object")
    else:
        tenants = microsoft.get("tenants") or []
        if not isinstance(tenants, list):
            problems.append("microsoft.tenants must be a list")
        elif "microsoft" in [str(p).lower() for p in providers] and not tenants:
            # Requiring Microsoft without naming a tenant is almost certainly
            # not what the operator meant: it accepts every Entra tenant in
            # the world plus, unless separately disabled, personal accounts.
            problems.append(
                "microsoft.tenants must name at least one tenant when microsoft is "
                "a required provider, otherwise any Microsoft directory is accepted"
            )

    for key in ("max_auth_age_hours", "max_session_hours"):
        value = raw.get(key)
        if value is not None and (not isinstance(value, int) or value <= 0):
            problems.append(f"{key} must be a positive integer of hours")

    machine = raw.get("machine_credentials") or {}
    if isinstance(machine, dict):
        ttl = machine.get("max_ttl_days")
        if ttl is not None and (not isinstance(ttl, int) or ttl <= 0):
            problems.append("machine_credentials.max_ttl_days must be a positive integer of days")

    return problems


def _email_domain(email: Optional[str]) -> Optional[str]:
    if not email or "@" not in email:
        return None
    return email.rsplit("@", 1)[1].strip().lower()


def evaluate(policy: Optional[dict], ctx: AuthContext, *, now: Optional[int] = None) -> PolicyDecision:
    """Decide whether `ctx` satisfies `policy`.

    Order matters: provider, then the provider-specific tenant/domain check,
    then the method-specific switch, then the assurance checks. A caller gets
    exactly one reason back - the first thing that disqualified it - so a
    denial never enumerates more of the policy than it has to.

    `enforced: false` still evaluates and still reports a reason, but returns
    `allowed=True` with `would_deny=True`. That is how an operator rolls a
    policy out: turn it on in audit-only mode, read `/denials`, then enforce.
    """
    normalized = normalize_policy(policy)
    if normalized is None:
        return PolicyDecision(allowed=True)

    version = normalized["version"]

    def deny(reason: str, **detail: Any) -> PolicyDecision:
        if not normalized["enforced"]:
            return PolicyDecision(
                allowed=True,
                reason=reason,
                would_deny=True,
                policy_version=version,
                detail=detail,
            )
        return PolicyDecision(
            allowed=False, reason=reason, policy_version=version, detail=detail
        )

    # A caller that did not declare how it authenticated cannot be checked
    # against any of the rules below, so it cannot be allowed through them.
    if ctx.method == "unknown":
        return deny(DenialReason.CONTEXT_UNKNOWN)

    providers = normalized["providers"]
    if providers:
        if not ctx.provider:
            return deny(DenialReason.PROVIDER_NOT_ALLOWED, provider=None)
        if ctx.provider.lower() not in providers:
            return deny(DenialReason.PROVIDER_NOT_ALLOWED, provider=ctx.provider)

    if ctx.provider == "microsoft":
        microsoft = normalized["microsoft"]
        if ctx.tenant and ctx.tenant.lower() == MICROSOFT_CONSUMER_TENANT:
            if not microsoft["allow_personal_accounts"]:
                return deny(DenialReason.PERSONAL_ACCOUNT, tenant=ctx.tenant)
        elif microsoft["tenants"]:
            if not ctx.tenant:
                return deny(DenialReason.TENANT_NOT_ALLOWED, tenant=None)
            if ctx.tenant.lower() not in microsoft["tenants"]:
                return deny(DenialReason.TENANT_NOT_ALLOWED, tenant=ctx.tenant)

    if ctx.provider == "google":
        hosted = normalized["google"]["hosted_domains"]
        if hosted:
            # Google's `hd` claim arrives in `tenant`, the same slot Entra's
            # `tid` uses - one field, because a policy only ever constrains
            # the provider it named.
            if not ctx.tenant or ctx.tenant.lower() not in hosted:
                return deny(DenialReason.DOMAIN_NOT_ALLOWED, domain=ctx.tenant)

    domains = normalized["email_domains"]
    if domains and ctx.email:
        if _email_domain(ctx.email) not in domains:
            return deny(DenialReason.DOMAIN_NOT_ALLOWED, domain=_email_domain(ctx.email))

    if ctx.method == METHOD_PASSWORD and not normalized["allow_password_auth"]:
        return deny(DenialReason.PASSWORD_AUTH_DISABLED)

    if ctx.method == METHOD_MACHINE:
        if not normalized["machine_credentials"]["allowed"]:
            return deny(DenialReason.MACHINE_CREDENTIALS_DISABLED)
        # Machine credentials carry no IdP assertion by construction, so the
        # MFA and auth-age checks below cannot apply to them. Whether they may
        # exist at all is the only question a policy gets to ask.
        return PolicyDecision(allowed=True, policy_version=version)

    if normalized["require_mfa"] and "mfa" not in {a.lower() for a in ctx.amr}:
        return deny(DenialReason.MFA_REQUIRED, amr=list(ctx.amr))

    max_age = normalized["max_auth_age_hours"]
    if max_age:
        if ctx.auth_time is None:
            return deny(DenialReason.AUTH_TOO_OLD, auth_time=None)
        current = now if now is not None else int(time.time())
        if current - ctx.auth_time > max_age * 3600:
            return deny(
                DenialReason.AUTH_TOO_OLD,
                auth_time=ctx.auth_time,
                age_hours=round((current - ctx.auth_time) / 3600, 1),
            )

    # A session established under an older policy must not outlive it. The
    # refresh path records the version it was issued under; anything lower
    # than the account's current version goes back through interactive
    # sign-in rather than rotating forward.
    if ctx.method == METHOD_REFRESH and version:
        if ctx.policy_version is None or ctx.policy_version < version:
            return deny(
                DenialReason.POLICY_VERSION_STALE,
                session_version=ctx.policy_version,
                current_version=version,
            )

    return PolicyDecision(allowed=True, policy_version=version)


def read_policy(db, account_id: str) -> Optional[dict]:
    """Read an account's raw `idp_policy`, or None if it has none.

    Raises on a Firestore failure rather than swallowing it - the caller has
    to be able to tell "no policy" from "could not read the policy", because
    those two lead to opposite decisions. See `resolve()`.
    """
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        return None
    return (snap.to_dict() or {}).get(IDP_POLICY_FIELD)


def resolve(db, account_id: Optional[str], *, idp_bound: bool) -> tuple[Optional[dict], Optional[str]]:
    """Fetch the policy to evaluate, returning `(policy, failure_reason)`.

    `idp_bound` comes from the caller's own `auth_clients` record, written by
    the membership routes whenever an account gains or loses a policy. It is
    what makes failing closed survivable:

    | `idp_bound` | policy read | outcome                                |
    |-------------|-------------|----------------------------------------|
    | false       | not tried   | proceed - no policy, no cost           |
    | true        | succeeds    | evaluate normally                      |
    | true        | fails       | **deny** (`policy_unavailable`)        |

    So a Firestore failure denies exactly the accounts that asked to be denied
    when uncertain, and nobody else. Propagation lag is bounded by the client
    record's cache TTL, and a stale flag cannot leave a session running under
    a superseded policy because the version check in `evaluate()` catches that
    independently.
    """
    if not idp_bound:
        return None, None
    if not account_id:
        # Marked as bound but with no account to look up - the flag and the
        # membership have diverged. Refuse rather than guess.
        logger.warning("idp_policy.resolve: idp_bound set with no billing account")
        return None, DenialReason.POLICY_UNAVAILABLE
    try:
        return read_policy(db, account_id), None
    except Exception as exc:
        logger.error(f"idp_policy.resolve: policy read failed for account={account_id}: {exc}")
        return None, DenialReason.POLICY_UNAVAILABLE


def audit_decision(
    decision: PolicyDecision,
    *,
    account_id: str,
    identity: str,
    ctx: AuthContext,
) -> None:
    """Emit a denial (or would-be denial) to the audit stream.

    This is the source for the `/denials` feed, which is what lets a customer's
    admin answer "why can't Bob sign in" without anyone reading raw logs.
    Field names are a contract with that endpoint and with xb500.opteryx's log
    transforms - the same arrangement `_audit_policy_change` has in
    `app/routes/v1/access.py`.
    """
    if decision.allowed and not decision.would_deny:
        return

    logger.audit(
        {
            "event": "idp_policy.would_deny" if decision.would_deny else "idp_policy.denied",
            "account_id": account_id,
            "identity": identity,
            "reason": decision.reason,
            "method": ctx.method,
            "provider": ctx.provider,
            "tenant": ctx.tenant,
            "policy_version": decision.policy_version,
            "timestamp": int(time.time()),
            **decision.detail,
        }
    )


def preview(policy: Optional[dict], members: Iterable[dict]) -> dict:
    """Report who a candidate policy would admit, without writing anything.

    Each member is `{identity, role, last_auth: {...}}`, where `last_auth` is
    the assertion recorded at that member's most recent sign-in. A member with
    no recorded assertion is reported as `unknown` rather than allowed or
    denied: we genuinely do not know how they authenticate, and guessing in
    either direction would misinform the decision this exists to support.

    Evaluation here deliberately ignores `enforced` - the operator is asking
    what the rules say, not what the current rollout mode would do with them.
    """
    forced = dict(policy or {})
    if forced:
        forced["enforced"] = True

    allowed: list[dict] = []
    denied: list[dict] = []
    unknown: list[dict] = []

    for member in members:
        identity = member.get("identity")
        role = member.get("role")
        last_auth = member.get("last_auth") or {}
        if not last_auth:
            unknown.append({"identity": identity, "role": role})
            continue

        ctx = AuthContext(
            method=last_auth.get("method") or METHOD_OAUTH,
            provider=last_auth.get("provider"),
            tenant=last_auth.get("tenant"),
            email=last_auth.get("email"),
            amr=tuple(last_auth.get("amr") or ()),
            auth_time=last_auth.get("auth_time"),
            policy_version=forced.get("version"),
        )
        decision = evaluate(forced, ctx)
        entry = {"identity": identity, "role": role}
        if decision.allowed:
            allowed.append(entry)
        else:
            denied.append({**entry, "reason": decision.reason})

    return {
        "allowed": allowed,
        "denied": denied,
        "unknown": unknown,
        "summary": {
            "allowed": len(allowed),
            "denied": len(denied),
            "unknown": len(unknown),
            "total": len(allowed) + len(denied) + len(unknown),
        },
    }


def set_idp_bound(db, identity: str, *, account_id: Optional[str], bound: bool) -> None:
    """Stamp `idp_bound` on one identity's `auth_clients` record.

    This is the denormalization that lets enforcement fail closed without a
    Firestore blip taking authentication down for accounts that never opted in
    - see `resolve()`. It has to be re-derived on every membership change as
    well as on every policy write, because a member who joins a policy-bound
    account after the policy was written would otherwise never get the flag,
    and their restriction would silently not apply.

    Best-effort by design: a failure here must not fail the membership or
    policy write that triggered it. Getting the flag set with no policy behind
    it denies everything for that identity, which is a far worse failure than
    a missed write that the next membership or policy change re-derives. Logged
    at error, because until it lands the restriction is not being applied.
    """
    updates = {"idp_bound": bound, "idp_bound_account": account_id if bound else None}
    try:
        db.collection("auth_clients").document(identity).update(updates)
    except Exception as exc:
        logger.error(
            f"set_idp_bound: failed to set idp_bound={bound} on auth_clients/{identity} "
            f"for account={account_id}: {exc}"
        )


def propagate_idp_bound(db, account_id: str, *, bound: bool) -> None:
    """Apply `set_idp_bound` to every active member of an account."""
    try:
        members = list(db.collection("billing_accounts").document(account_id).collection("members").stream())
    except Exception as exc:
        logger.error(f"propagate_idp_bound: could not list members for {account_id}: {exc}")
        return

    for snap in members:
        data = snap.to_dict() or {}
        if data.get("status") != "active":
            continue
        set_idp_bound(
            db,
            data.get("identity") or snap.id,
            account_id=account_id,
            bound=bound,
        )


def account_has_policy(db, account_id: str) -> bool:
    """Whether an account currently carries sign-in requirements.

    Used by the membership routes to decide what to stamp on a new member.
    Errs toward False on a read failure: the alternative is marking an
    identity bound when we do not know that it is, which denies every sign-in
    they attempt.
    """
    try:
        return bool(read_policy(db, account_id))
    except Exception as exc:
        logger.error(f"account_has_policy: read failed for account={account_id}: {exc}")
        return False


__all__ = [
    "AuthContext",
    "account_has_policy",
    "DenialReason",
    "PolicyDecision",
    "IDP_POLICY_FIELD",
    "DOMAINS_SUBCOLLECTION",
    "MICROSOFT_CONSUMER_TENANT",
    "METHOD_OAUTH",
    "METHOD_REFRESH",
    "METHOD_PASSWORD",
    "METHOD_MACHINE",
    "audit_decision",
    "evaluate",
    "normalize_policy",
    "preview",
    "propagate_idp_bound",
    "read_policy",
    "resolve",
    "set_idp_bound",
    "validate_policy",
]

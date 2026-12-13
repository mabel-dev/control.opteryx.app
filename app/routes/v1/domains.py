"""`/v1/accounts/{account_id}/domains` - email domains an account has claimed.

A verified domain is what closes the registration side door described in
authenticate.opteryx's `docs/design/idp-policy.md` §5: without it, a user
denied by an account's sign-in requirements is not blocked, merely bounced to
register.opteryx, where they create a fresh free-plan account with the same
corporate email address. Once `customer.com` is verified, a sign-up in that
domain may only land in that account, and only if it satisfies the account's
policy.

Verification is a DNS TXT record containing an account-scoped token. That is
deliberately the weaker, more universal proof: it needs no cooperation from
the customer's mail provider and no inbound email handling, and the thing
being proved - "this account controls this domain" - is exactly what a TXT
record demonstrates.

A claim is inert until verified. `POST` records the intent and hands back the
token; nothing about sign-up or sign-in changes until `POST .../verify`
succeeds.

Each claim also carries the policy docs/design/domain-locking.md §3.1
describes - `status`, `auto_join`, `default_role`, `allow_subdomains`,
`default_workspaces`, `guest_allowlist`, `contact_hint` - edited with
`PATCH .../domains/{domain}`. Enforcement reads it: the lock
(`app.domain_lock`, at every membership write), auto-join
(`app.routes.v1.domain_join`) and the daily re-check
(`app.domain_reverification`).

The public API reference for these routes is `app.routes.v1.domain_docs`.
"""

import hashlib
import hmac
import re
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
from google.api_core.exceptions import Aborted
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import NotFound
from google.cloud import firestore
from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import StrictBool
from pydantic import StrictStr

from app.routes.v1 import domain_docs
from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.core import _get_firestore_client
from app.domain_claims import CLAIM_STATUSES  # noqa: F401 - re-exported
from app.domain_claims import DOMAIN_RE
from app.domain_claims import ENFORCING_STATUSES
from app.domain_claims import PUBLIC_EMAIL_DOMAINS  # noqa: F401 - re-exported
from app.domain_claims import VERIFIED_DOMAINS_COLLECTION
from app.domain_claims import claim_defaults
from app.domain_claims import claim_status
from app.domain_claims import normalize_email
from app.domain_claims import public_email_domains
from app.idp_policy import DOMAINS_SUBCOLLECTION
from app.models.policy import workspace_policy_pattern
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Domains"])

TXT_RECORD_PREFIX = "opteryx-domain-verification"

# --- The claim document (domain-locking.md §3.1) ----------------------------

# Deliberately narrower than `VALID_ROLES` in members.py. Granting
# billing_admin to whoever registers with the right email suffix is privilege
# escalation by sign-up, and a domain claim must never mint a service account.
# Widening this later is easy; narrowing it once a customer depends on it is not.
DOMAIN_DEFAULT_ROLES = frozenset({"member"})

MAX_DEFAULT_WORKSPACES = 20
MAX_GUEST_ALLOWLIST = 500
_MAX_ADDRESS_LENGTH = 254

# `local@domain`: exactly one `@`, neither side blank, no whitespace. Not an
# RFC 5322 parser - these addresses are compared, never delivered to.
_ADDRESS_RE = re.compile(r"^[^@\s]+@[^@\s]+$")


class DomainClaimRequest(BaseModel):
    domain: str


class DomainPolicyUpdate(BaseModel):
    """`PATCH .../domains/{domain}`: every field optional, only those sent change.

    Unknown fields are refused rather than ignored, so a misspelt field name is
    a 422 and not a silent no-op on a security setting. Strict types for the
    same reason: `"auto_join": "false"` must not be read as true.
    """

    model_config = ConfigDict(extra="forbid")

    auto_join: Optional[StrictBool] = None
    default_role: Optional[StrictStr] = None
    allow_subdomains: Optional[StrictBool] = None
    default_workspaces: Optional[List[StrictStr]] = None
    guest_allowlist: Optional[List[StrictStr]] = None
    contact_hint: Optional[StrictStr] = None


def _parse_domain(raw: str) -> str:
    """Normalise a domain and check its syntax - no blocklist."""
    domain = (raw or "").strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if not domain or not DOMAIN_RE.match(domain):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{raw!r} is not a valid domain name",
        )
    return domain


def _normalize_domain(raw: str) -> str:
    """`_parse_domain`, then the public-provider blocklist.

    For the routes that acquire a domain or configure what it enforces: claim,
    verify and the policy PATCH. Not for release. Releasing only ever reduces
    what an account holds, so the blocklist protects nothing there, and applying
    it stranded any claim whose domain joined the list after it was made, with
    no way out through the API (domain-locking.md §8.3).
    """
    domain = _parse_domain(raw)
    if domain in public_email_domains():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"{domain} is a public email provider and cannot be claimed by an account"
            ),
        )
    return domain


def _verification_token(account_id: str, domain: str) -> str:
    """Derive the TXT-record token for this (account, domain).

    Derived rather than random so it is stable across repeated `POST`s - an
    operator who claims the same domain twice must not find the record they
    already published no longer matches. Keyed on the account so a token
    published for one account cannot verify the domain for another, which is
    the whole point: possession of the record has to prove control *by this
    account*, not merely that somebody somewhere ran the endpoint.

    The key is not a secret in the authentication sense; it only needs to stop
    a third party predicting another account's token. `DOMAIN_VERIFICATION_KEY`
    should still be set per environment.
    """
    from opteryx_shared_services.config import get_config

    key = get_config("DOMAIN_VERIFICATION_KEY", "opteryx-domain-verification")
    digest = hmac.new(
        str(key).encode("utf-8"), f"{account_id}:{domain}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return digest[:32]


def _domains_collection(db, account_id: str):
    return _account_ref(db, account_id).collection(DOMAINS_SUBCOLLECTION)


def _registry_ref(db, domain: str):
    return db.collection(VERIFIED_DOMAINS_COLLECTION).document(domain)


HELD_BY_ANOTHER = "domain_held_by_another_account"


def _held_by_another(domain: str) -> HTTPException:
    """409 for a domain another billing account holds verified.

    The `{error, message}` shape every other domain refusal uses: the Billing
    page words this from the code, and `message` is there for everyone else.
    """
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "error": HELD_BY_ANOTHER,
            "message": "Another billing account has already verified this domain.",
        },
    )


def _current_holder(db, domain: str) -> Optional[str]:
    """The account holding `domain` verified, if any - asked of the registry
    first, then of the collection-group query that predates it.

    The query stays on this path until the M2 backfill has been run and its
    report is clean (domain-locking.md §7). Until then a domain verified before
    the registry existed has no registry document, and the registry alone would
    answer "nobody" for it. Both are read by the caller BEFORE any DNS lookup or
    transaction, so they decide the early 409; the transaction in
    `_commit_verification` is what makes the decision stick.

    Either read failing is a 504, never a "nobody": failing open here is two
    accounts verifying one domain.
    """
    try:
        snap = _registry_ref(db, domain).get()
    except Exception as exc:
        logger.error(f"_current_holder: registry read failed for domain={domain}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        ) from exc
    if snap.exists:
        return (snap.to_dict() or {}).get("account_id")
    return _find_verified_holder(db, domain)


@firestore.transactional
def _commit_verification(transaction, db, account_id: str, domain: str, updates: dict) -> dict:
    """§4: take `verified_domains/{domain}` and mark the claim verified, as one.

    Re-run by the decorator if anything it read moved before it committed, so a
    competing verification that lands mid-flight is SEEN on the retry and
    answered with a 409, rather than overwritten.

    Returns `{"claim": <claim data>, "written": bool}`. `written` is False when
    the claim was already enforcing by the time the transaction read it - a
    double-click - so the caller does not audit a second verification.
    """
    registry_ref = _registry_ref(db, domain)
    claim_ref = _domains_collection(db, account_id).document(domain)
    # Every read before any write: Firestore refuses a read after a write in a
    # transaction. `ref.get(transaction=)` is the eager read; `transaction.get`
    # would hand back a generator.
    held = registry_ref.get(transaction=transaction)
    claim = claim_ref.get(transaction=transaction)

    if held.exists and (held.to_dict() or {}).get("account_id") != account_id:
        raise _held_by_another(domain)
    if not claim.exists:
        # Released between the DNS check and now.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        )
    data = claim.to_dict() or {}
    if held.exists and claim_status(data) in ENFORCING_STATUSES:
        return {"claim": data, "written": False}

    if not held.exists:
        # `create`, not `set`: if the read above is somehow stale, the commit
        # fails with AlreadyExists instead of overwriting another holder.
        transaction.create(
            registry_ref,
            {"account_id": account_id, "domain": domain, "verified_at": updates["verified_at"]},
        )
    transaction.update(claim_ref, updates)
    return {"claim": {**data, **updates}, "written": True}


# What `_commit_release` did, which decides the response and the audit event.
RELEASE_DELETED = "deleted"  # a claim that never enforced, gone
RELEASE_REVOKED = "revoked"  # an enforcing claim, kept as history
RELEASE_ALREADY_REVOKED = "already_revoked"  # nothing to change
RELEASE_CLEARED = "cleared"  # a revoked claim, cleared from the list on request


@firestore.transactional
def _commit_release(
    transaction, db, account_id: str, domain: str, actor: str, now: int, clear: bool = False
) -> Optional[str]:
    """Release `domain` from this account, as one: one of the RELEASE_*
    outcomes, or None if there was nothing to release.

    - A claim that **enforces** (`verified`, `at_risk`) is **revoked**, not
      deleted (§6.4): `status: "revoked"`, `verified: False` for the legacy
      query, `revoked_at`/`revoked_by` stamped. Once a domain has locked people
      out, who held it and until when is history worth keeping.
    - A claim that never enforced (`pending`) is **deleted**: there is nothing
      to remember, and nothing should linger in the list.
    - A claim **already revoked** (lapsed, or removed before) is left as it
      is - unless `clear`, when it is deleted so it leaves the list. Only an
      explicit `clear` may: a plain release that finds the claim revoked has
      raced the re-check (or another admin), and must not erase the record
      the first revocation kept. Cleared, it locks nobody and the earlier
      audit event is the lasting record; its policy goes too, so added again
      the domain starts fresh.

    In every case the registry document goes too, if - and only if - it names
    this account. Without that a released domain would stay locked to an
    account that no longer claims it, with nothing anyone could do through the
    API; the other way round, releasing a merely *pending* claim must never
    free another account's verified domain. A registry document of this
    account's with no claim behind it (inconsistent data - the backfill
    reports it as ORPHANED) is released too, for the same reason §8.3 took the
    blocklist off this path: otherwise it is a lock with no way out.
    """
    registry_ref = _registry_ref(db, domain)
    claim_ref = _domains_collection(db, account_id).document(domain)
    claim = claim_ref.get(transaction=transaction)
    held = registry_ref.get(transaction=transaction)
    ours = held.exists and (held.to_dict() or {}).get("account_id") == account_id
    if not claim.exists and not ours:
        return None

    outcome = RELEASE_DELETED
    if claim.exists:
        current = claim_status(claim.to_dict() or {})
        if current in ENFORCING_STATUSES:
            transaction.update(
                claim_ref,
                {"status": "revoked", "verified": False, "revoked_at": now, "revoked_by": actor},
            )
            outcome = RELEASE_REVOKED
        elif current == "revoked":
            if clear:
                transaction.delete(claim_ref)
                outcome = RELEASE_CLEARED
            else:
                outcome = RELEASE_ALREADY_REVOKED
        else:
            transaction.delete(claim_ref)
    if ours:
        transaction.delete(registry_ref)
    return outcome


def _contended() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "error": "contended",
            "message": "this domain was being changed by another request at the same time; retry",
        },
    )


def _is_exhausted_retries(exc: ValueError) -> bool:
    """The transactional decorator gives up after `max_attempts` aborts by
    raising ValueError from the last `Aborted`. Any other ValueError is a bug
    and must not be dressed up as contention."""
    return isinstance(exc.__cause__, Aborted)


def _get_account_or_404(db, account_id: str) -> dict:
    snap = _account_ref(db, account_id).get()
    if not snap.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="account not found")
    return snap.to_dict() or {}


def _require_billing_admin(db, account_id: str, identity: str) -> dict:
    snap = _member_ref(db, account_id, identity).get()
    data = snap.to_dict() if snap.exists else None
    if not data or data.get("status") != "active":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="account not found")
    if data.get("role") != "billing_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="billing_admin role required"
        )
    return data


def _domain_out(domain: str, data: dict, account_id: str) -> dict:
    """A claim as the API shows it.

    Fields a pre-DOM-3 claim does not have yet are shown at their defaults, so
    every claim answers in one shape whether or not the backfill has reached it.
    """
    out = {
        "domain": domain,
        "status": claim_status(data),
        "verified": bool(data.get("verified")),
        "verified_at": data.get("verified_at"),
        "claimed_at": data.get("claimed_at"),
        "claimed_by": data.get("claimed_by"),
        "record_name": f"{TXT_RECORD_PREFIX}.{domain}",
        "record_value": _verification_token(account_id, domain),
    }
    for field, default in claim_defaults().items():
        out[field] = data.get(field, default)
    # When an at-risk claim's grace period runs out: the earliest moment the
    # next scheduled check that still finds no record revokes it (DOM-5 never
    # revokes on elapsed time alone). None for any other claim.
    out["grace_ends_at"] = None
    since = data.get("at_risk_since")
    if out["status"] == "at_risk" and isinstance(since, (int, float)):
        from app.domain_reverification import grace_seconds

        out["grace_ends_at"] = int(since) + grace_seconds()
    return out


def _policy_error(field: str, message: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail={"error": "invalid_policy", "field": field, "message": message},
    )


def _guest_address(raw: str, domain: str) -> str:
    """Normalise one `guest_allowlist` entry, or refuse it.

    Through `domain_claims.normalize_email` - the normaliser the lock itself
    compares with, so an entry stored here is exactly what `check_assignment`
    will look for: lowercased, plus-addressing stripped (or the allowlist would
    be a bypass one `+` wide), the domain in punycode (§8.1).

    The address must be in the claimed domain or below it. An address anywhere
    else is never subject to this claim's lock, so exempting it does nothing
    and listing it is a mistake worth saying out loud. Subdomains are accepted
    whatever `allow_subdomains` says, so flipping that flag never invalidates
    the list.
    """
    try:
        address = normalize_email(raw)
    except ValueError as exc:
        raise _policy_error("guest_allowlist", f"{raw!r} is not an email address") from exc
    address_domain = address.partition("@")[2]
    if address_domain != domain and not address_domain.endswith(f".{domain}"):
        raise _policy_error(
            "guest_allowlist", f"{raw!r} is not an address in {domain} or a subdomain of it"
        )
    return address


def _policy_changes(body: DomainPolicyUpdate, domain: str) -> dict:
    """Validate the fields the caller sent and return them normalised.

    Lists are de-duplicated in first-seen order, so the stored value - and the
    audit's before/after - reflects what the admin meant, not how many times
    they pasted it.
    """
    sent = body.model_fields_set
    for field in sent:
        if getattr(body, field) is None and field != "contact_hint":
            raise _policy_error(field, f"{field} cannot be null")

    changes: dict = {}
    if "auto_join" in sent:
        changes["auto_join"] = body.auto_join
    if "allow_subdomains" in sent:
        changes["allow_subdomains"] = body.allow_subdomains
    if "default_role" in sent:
        if body.default_role not in DOMAIN_DEFAULT_ROLES:
            raise _policy_error(
                "default_role",
                f"default_role must be one of {sorted(DOMAIN_DEFAULT_ROLES)}; "
                "promote people individually once they have joined",
            )
        changes["default_role"] = body.default_role
    if "default_workspaces" in sent:
        names: List[str] = []
        for name in body.default_workspaces:
            # The same rule workspace creation applies. DOM-8 grants on these
            # names, so one that could never be a workspace is refused here
            # rather than discovered at a new hire's first sign-in.
            try:
                workspace_policy_pattern(name)
            except ValueError as exc:
                raise _policy_error("default_workspaces", str(exc)) from exc
            if name not in names:
                names.append(name)
        if len(names) > MAX_DEFAULT_WORKSPACES:
            raise _policy_error(
                "default_workspaces", f"at most {MAX_DEFAULT_WORKSPACES} default workspaces"
            )
        changes["default_workspaces"] = names
    if "guest_allowlist" in sent:
        guests: List[str] = []
        for raw in body.guest_allowlist:
            address = _guest_address(raw, domain)
            if address not in guests:
                guests.append(address)
        if len(guests) > MAX_GUEST_ALLOWLIST:
            raise _policy_error(
                "guest_allowlist", f"at most {MAX_GUEST_ALLOWLIST} guest addresses"
            )
        changes["guest_allowlist"] = guests
    if "contact_hint" in sent:
        hint = (body.contact_hint or "").strip() or None
        if hint is not None and (
            len(hint) > _MAX_ADDRESS_LENGTH or not _ADDRESS_RE.match(hint)
        ):
            raise _policy_error("contact_hint", f"{body.contact_hint!r} is not an email address")
        changes["contact_hint"] = hint
    return changes


def _lookup_txt_records(domain: str) -> list[str]:
    """Read `opteryx-domain-verification.{domain}` TXT records.

    Isolated in its own function so tests can monkeypatch it - there is no
    useful way to assert on real DNS, and a test suite that depends on the
    resolver is a test suite that fails on a train.

    An authoritative "no such name" (NXDOMAIN) or "no TXT records here"
    (NoAnswer) is an ANSWER - the record is absent - and comes back as `[]`.
    That is what deleting the record produces, so it has to read as absent:
    raised, the re-check counted it as a failed lookup, and a deleted record
    never put its claim at risk. Only a lookup that got no answer at all
    (timeout, SERVFAIL, no nameservers) raises.
    """
    import dns.resolver  # imported lazily: only the verify path needs it

    try:
        answers = dns.resolver.resolve(f"{TXT_RECORD_PREFIX}.{domain}", "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    records: list[str] = []
    for answer in answers:
        # dnspython hands back the value quoted and possibly split into
        # multiple <=255-byte strings, which have to be rejoined.
        value = b"".join(answer.strings).decode("utf-8", errors="replace")
        records.append(value.strip())
    return records


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def _require_record(account_id: str, domain: str) -> None:
    """The TXT record this account was asked to publish is there, or a 400
    saying which of two different things went wrong.

    A DNS failure and a missing record are reported differently on purpose:
    "we could not resolve this" is a cue to wait and retry, "we resolved it and
    the record is not there" a cue to go and publish it.
    """
    expected = _verification_token(account_id, domain)
    try:
        records = _lookup_txt_records(domain)
    except Exception as exc:
        logger.warning(f"verify_domain: DNS lookup failed for {domain}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "dns_lookup_failed",
                "message": (
                    f"could not read TXT records for {TXT_RECORD_PREFIX}.{domain}; "
                    "if you have just published the record, DNS may not have "
                    "propagated yet"
                ),
                "record_name": f"{TXT_RECORD_PREFIX}.{domain}",
                "record_value": expected,
            },
        ) from exc

    # compare_digest for the same reason it is used on any token comparison:
    # the token is unguessable only as long as it cannot be discovered a byte
    # at a time.
    if not any(hmac.compare_digest(record, expected) for record in records):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "record_not_found",
                "message": f"no matching TXT record at {TXT_RECORD_PREFIX}.{domain}",
                "record_name": f"{TXT_RECORD_PREFIX}.{domain}",
                "record_value": expected,
                "records_found": len(records),
            },
        )


@router.get(
    "/v1/accounts/{account_id}/domains", status_code=status.HTTP_200_OK, **domain_docs.LIST_DOMAINS
)
def list_domains(
    account_id: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """List claimed domains and their verification state."""
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    domains = []
    for snap in _domains_collection(db, account_id).stream():
        domains.append(_domain_out(snap.id, snap.to_dict() or {}, account_id))
    return {"domains": domains, "count": len(domains)}


@router.post(
    "/v1/accounts/{account_id}/domains",
    status_code=status.HTTP_201_CREATED,
    **domain_docs.CLAIM_DOMAIN,
)
def claim_domain(
    account_id: str,
    body: DomainClaimRequest,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Claim a domain, returning the TXT record to publish.

    Idempotent: re-claiming a domain this account already holds returns the
    same token and leaves any existing verification intact, rather than
    resetting it. Claiming a domain another account has *verified* is a 409 -
    an unverified claim elsewhere is not an obstacle, since it proves nothing.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _normalize_domain(body.domain)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    existing_snap = _domains_collection(db, account_id).document(domain).get()
    if existing_snap.exists:
        return _domain_out(domain, existing_snap.to_dict() or {}, account_id)

    holder = _current_holder(db, domain)
    if holder and holder != account_id:
        raise _held_by_another(domain)

    doc = {
        "domain": domain,
        "status": "pending",
        "verified": False,
        "verified_at": None,
        "claimed_at": int(time.time()),
        "claimed_by": identity,
        **claim_defaults(),
    }
    _domains_collection(db, account_id).document(domain).set(doc)
    logger.audit(
        {
            "event": "domain.claimed",
            "actor": identity,
            "account_id": account_id,
            "domain": domain,
            "timestamp": int(time.time()),
        }
    )
    return _domain_out(domain, doc, account_id)


@router.post(
    "/v1/accounts/{account_id}/domains/{domain}/verify",
    status_code=status.HTTP_200_OK,
    **domain_docs.VERIFY_DOMAIN,
)
def verify_domain(
    account_id: str,
    domain: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Check DNS for the expected TXT record and mark the domain verified.

    A DNS failure and a missing record are reported differently on purpose:
    "we could not resolve this" is an operator's cue to wait and retry, while
    "we resolved it and the record is not there" is a cue to go and publish
    it. Collapsing both into one message is how domain verification gets a
    reputation for being flaky.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _normalize_domain(domain)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    ref = _domains_collection(db, account_id).document(domain)
    snap = ref.get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        )
    data = snap.to_dict() or {}
    if claim_status(data) == "at_risk":
        return _recover_at_risk(db, identity, account_id, domain)
    if data.get("verified"):
        return _domain_out(domain, data, account_id)

    # Early, and outside the transaction, so a domain already held elsewhere is
    # refused before DNS is asked anything - even a valid record cannot pass.
    holder = _current_holder(db, domain)
    if holder and holder != account_id:
        raise _held_by_another(domain)

    _require_record(account_id, domain)

    # `status` and `verified` move together until §7 retires the boolean. The
    # successful lookup is also the claim's first check, which DOM-5's
    # re-verification counts from. A claim that lapsed (`revoked` by
    # re-verification) and is verified again starts clean: no leftover
    # at-risk episode, revocation or record of notices sent.
    now = int(time.time())
    updates = {
        "status": "verified",
        "verified": True,
        "verified_at": now,
        "last_checked_at": now,
        "check_failures": 0,
        "at_risk_since": None,
        "at_risk_notices": [],
        "revoked_at": None,
        "revoked_by": None,
    }
    try:
        result = _commit_verification(db.transaction(), db, account_id, domain, updates)
    except AlreadyExists as exc:
        # The registry document appeared after the transaction read it as
        # absent. Whoever made it holds the domain; if that is somebody else,
        # this is the same 409 the read would have given.
        holder = _current_holder(db, domain)
        if holder and holder != account_id:
            raise _held_by_another(domain) from exc
        raise _contended() from exc
    except ValueError as exc:
        if _is_exhausted_retries(exc):
            raise _contended() from exc
        raise
    if result["written"]:
        logger.audit(
            {
                "event": "domain.verified",
                "actor": identity,
                "account_id": account_id,
                "domain": domain,
                "timestamp": int(time.time()),
            }
        )
    out = _domain_out(domain, result["claim"], account_id)
    # §6.3: verification never moves anyone; it reports who is already in
    # another account, and the admin decides via `.../affected`. Imported here:
    # that module imports this one. None if it could not be read - a report
    # never fails a verification that has already happened.
    from app.routes.v1.domain_affected import affected_summary

    out["affected_users"] = affected_summary(db, account_id, domain, result["claim"])
    return out


def _recover_at_risk(db, identity: str, account_id: str, domain: str) -> dict:
    """Check DNS now for an at-risk claim, and recover it if the record is back.

    What the scheduled re-verification does on finding the record (DOM-5),
    brought forward so an admin who republishes it is not left waiting a day
    with the banner still up. The same transition and the same transaction,
    which writes only if the claim is still at risk. A record still missing is
    the usual 400 and changes nothing: only the scheduler, on a run that
    resolved the name, moves a grace period on.
    """
    from app import domain_reverification as reverify

    _require_record(account_id, domain)
    now = int(time.time())
    ref = _domains_collection(db, account_id).document(domain)
    updates, event = reverify.plan_transition(
        {"status": "at_risk"}, reverify.PRESENT, now, reverify.grace_seconds()
    )
    try:
        recovered = reverify._apply(db.transaction(), db, account_id, domain, "at_risk", updates)
    except ValueError as exc:
        if _is_exhausted_retries(exc):
            raise _contended() from exc
        raise
    if recovered:
        logger.audit(
            {
                "event": event,
                "actor": identity,
                "account_id": account_id,
                "domain": domain,
                "timestamp": now,
            }
        )
    snap = ref.get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        )
    return _domain_out(domain, snap.to_dict() or {}, account_id)


@router.patch(
    "/v1/accounts/{account_id}/domains/{domain}",
    status_code=status.HTTP_200_OK,
    **domain_docs.UPDATE_POLICY,
)
def update_domain_policy(
    account_id: str,
    domain: str,
    body: DomainPolicyUpdate,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Change a verified claim's policy (domain-locking.md §3.1, §10).

    Only a claim that enforces - `verified`, or `at_risk`, which keeps its lock
    through the grace period - can be configured: policy on a claim that
    enforces nothing is a setting that silently does nothing, and it would come
    into force unreviewed the day the claim verified. Anything else is a 409.

    Every field that actually changes is audited once, as one
    `domain.policy_changed` event carrying `before` and `after` for exactly
    those fields. A PATCH that changes nothing writes nothing and audits
    nothing.
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _normalize_domain(domain)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)
    requested = _policy_changes(body, domain)

    ref = _domains_collection(db, account_id).document(domain)
    snap = ref.get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        )
    data = snap.to_dict() or {}
    current_status = claim_status(data)
    if current_status not in ENFORCING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "claim_not_verified",
                "message": "verify the domain before configuring what its claim enforces",
                "status": current_status,
            },
        )

    current = {**claim_defaults(), **data}
    changed = {field: value for field, value in requested.items() if current[field] != value}
    if not changed:
        return _domain_out(domain, data, account_id)

    try:
        ref.update(changed)
    except NotFound as exc:
        # Released between the read and the write.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="domain has not been claimed"
        ) from exc
    logger.audit(
        {
            "event": "domain.policy_changed",
            "actor": identity,
            "account_id": account_id,
            "domain": domain,
            "timestamp": int(time.time()),
            "before": {field: current[field] for field in changed},
            "after": changed,
        }
    )
    return _domain_out(domain, {**data, **changed}, account_id)


@router.delete(
    "/v1/accounts/{account_id}/domains/{domain}",
    status_code=status.HTTP_200_OK,
    **domain_docs.RELEASE_DOMAIN,
)
def release_domain(
    account_id: str,
    domain: str,
    clear: bool = Query(False, description="Clear a lapsed (revoked) domain from the list."),
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Release a claimed domain: revoke it if it was enforcing, delete it if not.

    Note this can widen who may sign up - a domain that was routing new
    `@customer.com` users into this account stops doing so - which is why it
    is billing_admin-only and audited. No membership changes (§6.4): everyone
    already in the account stays exactly where they are.

    A verified or at-risk claim is kept with `status: "revoked"` and audited as
    `domain.revoked`; a pending claim is deleted and audited as
    `domain.released`. Releasing an already-revoked (lapsed) claim changes
    nothing and audits nothing - unless `clear=true`, which deletes it from
    the list, audited as `domain.cleared`. The domain is free for any account to claim and verify,
    this one included - verify works directly on a revoked claim.

    The response keeps `released: true` in every case, for any deployed UI
    that reads it (§10), and says in `revoked` whether the claim was kept.

    The path is parsed but NOT checked against the public-provider blocklist:
    a domain added to the list after it was claimed must still be releasable
    (domain-locking.md §8.3).
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _parse_domain(domain)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    now = int(time.time())
    try:
        outcome = _commit_release(
            db.transaction(), db, account_id, domain, identity, now, clear=clear
        )
    except ValueError as exc:
        if _is_exhausted_retries(exc):
            raise _contended() from exc
        raise
    if outcome is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="domain not found")
    if outcome != RELEASE_ALREADY_REVOKED:
        event = {RELEASE_REVOKED: "domain.revoked", RELEASE_CLEARED: "domain.cleared"}
        logger.audit(
            {
                "event": event.get(outcome, "domain.released"),
                "actor": identity,
                "account_id": account_id,
                "domain": domain,
                "timestamp": now,
            }
        )
    return {
        "domain": domain,
        "released": True,
        "revoked": outcome in (RELEASE_REVOKED, RELEASE_ALREADY_REVOKED),
    }


def _find_verified_holder(db, domain: str) -> Optional[str]:
    """Return the account id that has verified `domain`, if any.

    No longer the decision on its own: `_current_holder` asks the registry
    first and falls back to this only for domains verified before the registry
    existed. Once M2 has run clean this leaves the request path and becomes
    DOM-5's reconciliation check - comparing the two and reporting where they
    disagree (domain-locking.md §4).

    A collection-group query across every account's `domains` subcollection,
    the same shape `find_existing_membership` uses for members. A domain may
    be *claimed* by several accounts at once - a claim proves nothing - but
    only one can hold it verified.
    """
    try:
        query = (
            db.collection_group(DOMAINS_SUBCOLLECTION)
            .where("domain", "==", domain)
            .where("verified", "==", True)
            .limit(1)
        )
        for snap in query.stream():
            parent = snap.reference.parent.parent
            return parent.id if parent else None
    except Exception as exc:
        # Failing open here would let two accounts verify the same domain,
        # so the caller is told to retry rather than allowed through.
        logger.error(f"_find_verified_holder: query failed for domain={domain}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="dependent service unavailable: firestore",
        ) from exc
    return None

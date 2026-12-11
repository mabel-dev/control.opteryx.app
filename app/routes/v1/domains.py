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
`PATCH .../domains/{domain}`. Nothing reads that policy yet: it is stored and
validated ahead of the enforcement that will (DOM-6 onwards).
"""

import hashlib
import hmac
import re
import time
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from google.api_core.exceptions import Aborted
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import NotFound
from google.cloud import firestore
from pydantic import BaseModel
from pydantic import ConfigDict
from pydantic import StrictBool
from pydantic import StrictStr

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.core import _get_firestore_client
from app.idp_policy import DOMAINS_SUBCOLLECTION
from app.models.policy import workspace_policy_pattern
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Domains"])

TXT_RECORD_PREFIX = "opteryx-domain-verification"

# `verified_domains/{domain}` -> `{account_id, domain, verified_at}`: one
# document per domain that some account holds verified (domain-locking.md
# §3.2, §4). Firestore has no unique constraint, so "one holder per domain" is
# held by making the domain a document ID and creating it inside the same
# transaction that marks the claim verified.
#
# It lives in the CLIENTS database, beside the claims it indexes: a Firestore
# transaction cannot span databases, and §4 needs the registry document and
# the claim written in one.
VERIFIED_DOMAINS_COLLECTION = "verified_domains"

# Rejects the obvious nonsense (schemes, paths, ports, bare TLDs) without
# pretending to be a full public-suffix implementation. The DNS lookup is the
# real gate; this is here so an obviously malformed claim fails at the point
# the operator can still see why.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

# Domains nobody may claim: verifying one would let an account capture every
# consumer sign-up on that provider.
#
# This set is the FLOOR, not the whole list. `PUBLIC_EMAIL_DOMAINS` in config
# adds to it - so a new free provider needs a config change rather than a
# deploy - but can never take anything away: an empty, missing or malformed
# config value leaves exactly this set in force (domain-locking.md §8.3).
PUBLIC_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "icloud.com",
        "me.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
        "gmx.com",
        "mail.com",
        "yandex.com",
        "qq.com",
    }
)


# --- The claim document (domain-locking.md §3.1) ----------------------------

CLAIM_STATUSES = ("pending", "verified", "at_risk", "revoked")

# The statuses in which a claim enforces anything. `at_risk` is one of them:
# the lock rides out the grace period, only auto-join is suspended (§5).
ENFORCING_STATUSES = frozenset({"verified", "at_risk"})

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


def claim_defaults() -> dict:
    """The policy, re-verification and revocation fields every claim carries,
    at their defaults (§3.1).

    A fresh dict, with fresh lists, on every call: a module-level constant
    would let one caller's `append` edit every later claim.
    """
    return {
        "auto_join": False,
        "default_role": "member",
        "allow_subdomains": False,
        "default_workspaces": [],
        "guest_allowlist": [],
        "contact_hint": None,
        "last_checked_at": None,
        "at_risk_since": None,
        "check_failures": 0,
        "revoked_at": None,
        "revoked_by": None,
    }


def claim_status(data: dict) -> str:
    """The claim's status, derived from `verified` where it has none.

    `status` and `verified` are dual-written until §7's field removal. A claim
    with a recognised `status` is taken at its word; one without (written before
    DOM-3, and not yet reached by `scripts/backfill_domain_claims.py`) is
    `verified` or `pending` according to the old boolean.
    """
    current = data.get("status")
    if current in CLAIM_STATUSES:
        return current
    return "verified" if data.get("verified") else "pending"


def _configured_domains(value: Any) -> set:
    """Parse the `PUBLIC_EMAIL_DOMAINS` config value.

    A comma-separated string or a list, since the config document can hold
    either. Any other type, and any entry that is not a domain, contributes
    nothing - the safe way for a malformed value to fail, because this set only
    ever adds to the floor.
    """
    if isinstance(value, str):
        items: Iterable[Any] = value.split(",")
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = value
    else:
        return set()
    out = set()
    for item in items:
        if not isinstance(item, str):
            continue
        domain = item.strip().lower().rstrip(".")
        if domain and _DOMAIN_RE.match(domain):
            out.add(domain)
    return out


def public_email_domains() -> frozenset:
    """The blocklist in force: the in-code floor, plus whatever config adds."""
    return PUBLIC_EMAIL_DOMAINS | _configured_domains(get_config("PUBLIC_EMAIL_DOMAINS", None))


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
    if not domain or not _DOMAIN_RE.match(domain):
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


def _held_by_another(domain: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail="this domain is already verified by another account",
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


@firestore.transactional
def _commit_release(transaction, db, account_id: str, domain: str) -> bool:
    """Delete the claim and, if this account holds it, the registry document -
    as one. False if there was neither to delete.

    Without the registry delete a released domain would stay locked to an
    account that no longer claims it, with nothing anyone could do through the
    API. The ownership check matters just as much the other way: releasing a
    merely *pending* claim must never free another account's verified domain.

    A registry document of this account's with no claim behind it (only
    reachable through inconsistent data - the backfill reports it as
    ORPHANED) is released too, for the same reason §8.3 took the blocklist off
    this path: otherwise it is a lock with no way out through the API.
    """
    registry_ref = _registry_ref(db, domain)
    claim_ref = _domains_collection(db, account_id).document(domain)
    claim = claim_ref.get(transaction=transaction)
    held = registry_ref.get(transaction=transaction)
    ours = held.exists and (held.to_dict() or {}).get("account_id") == account_id
    if not claim.exists and not ours:
        return False
    if claim.exists:
        transaction.delete(claim_ref)
    if ours:
        transaction.delete(registry_ref)
    return True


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
    return out


def _policy_error(field: str, message: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail={"error": "invalid_policy", "field": field, "message": message},
    )


def _guest_address(raw: str, domain: str) -> str:
    """Normalise one `guest_allowlist` entry, or refuse it.

    Trimmed and lowercased, with plus-addressing stripped - `ginny+ci@` is
    `ginny@`, or the allowlist would be a bypass one `+` wide (§8.1). DOM-6's
    `normalize_email` is meant to be the one normaliser for claim and lookup
    alike; this must be replaced by it, not kept alongside it.

    The address must be in the claimed domain or below it. An address anywhere
    else is never subject to this claim's lock, so exempting it does nothing
    and listing it is a mistake worth saying out loud. Subdomains are accepted
    whatever `allow_subdomains` says, so flipping that flag never invalidates
    the list.
    """
    address = raw.strip().lower()
    if len(address) > _MAX_ADDRESS_LENGTH or not _ADDRESS_RE.match(address):
        raise _policy_error("guest_allowlist", f"{raw!r} is not an email address")
    local, _, address_domain = address.partition("@")
    local = local.split("+", 1)[0]
    if not local:
        raise _policy_error("guest_allowlist", f"{raw!r} is not an email address")
    if address_domain != domain and not address_domain.endswith(f".{domain}"):
        raise _policy_error(
            "guest_allowlist", f"{raw!r} is not an address in {domain} or a subdomain of it"
        )
    return f"{local}@{address_domain}"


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
    """
    import dns.resolver  # imported lazily: only the verify path needs it

    answers = dns.resolver.resolve(f"{TXT_RECORD_PREFIX}.{domain}", "TXT")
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


@router.get("/v1/accounts/{account_id}/domains", status_code=status.HTTP_200_OK)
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


@router.post("/v1/accounts/{account_id}/domains", status_code=status.HTTP_201_CREATED)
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


@router.post("/v1/accounts/{account_id}/domains/{domain}/verify", status_code=status.HTTP_200_OK)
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
    if data.get("verified"):
        return _domain_out(domain, data, account_id)

    # Early, and outside the transaction, so a domain already held elsewhere is
    # refused before DNS is asked anything - even a valid record cannot pass.
    holder = _current_holder(db, domain)
    if holder and holder != account_id:
        raise _held_by_another(domain)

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
    return _domain_out(domain, result["claim"], account_id)


@router.patch("/v1/accounts/{account_id}/domains/{domain}", status_code=status.HTTP_200_OK)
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

    Nothing reads this policy yet. It is stored and validated now so the
    enforcement that reads it (DOM-6 onwards) lands against data that already
    holds its invariants.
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


@router.delete("/v1/accounts/{account_id}/domains/{domain}", status_code=status.HTTP_200_OK)
def release_domain(
    account_id: str,
    domain: str,
    claims: Dict[str, Any] = Depends(require_bearer_token),
) -> dict:
    """Release a claimed domain.

    Note this can widen who may sign up - a domain that was routing new
    `@customer.com` users into this account stops doing so - which is why it
    is billing_admin-only and audited.

    The path is parsed but NOT checked against the public-provider blocklist:
    a domain added to the list after it was claimed must still be releasable
    (domain-locking.md §8.3).
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _parse_domain(domain)
    db = _get_firestore_client(database=get_config("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    try:
        released = _commit_release(db.transaction(), db, account_id, domain)
    except ValueError as exc:
        if _is_exhausted_retries(exc):
            raise _contended() from exc
        raise
    if not released:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="domain not found")
    logger.audit(
        {
            "event": "domain.released",
            "actor": identity,
            "account_id": account_id,
            "domain": domain,
            "timestamp": int(time.time()),
        }
    )
    return {"domain": domain, "released": True}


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

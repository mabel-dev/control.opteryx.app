"""Domain claims: the rules, and the one place the lock is decided.

docs/design/domain-locking.md §6.5. A store-and-rules module beside
`app/billing_accounts.py` and `app/idp_policy.py`: it reads Firestore and
decides, and by this repo's convention raises no `HTTPException` - that is the
routes' job.

Two halves:

- **Primitives shared by every domain module** - the domain syntax, the
  public-provider blocklist, the claim document's statuses and defaults, the
  registry's name. They lived in `app/routes/v1/domains.py` until DOM-6; they
  moved here so that the routes can import the enforcement below without the
  enforcement importing the routes. `domains.py` re-exports the old names.

- **Enforcement** - `normalize_email`, `normalize_domain`, `identity_emails`
  and `check_assignment`, which every membership write calls through
  `app.domain_lock` (DOM-7), as do auto-join and migration. It was shipped
  first with no call sites on purpose: a pure decision is reviewable on its
  merits and risk-free to land.

**The registry decides whether a domain is locked, and to whom; the claim
supplies the policy.** `verified_domains/{domain}` exists exactly while some
account's claim enforces (`verified` or `at_risk`), so one read by key answers
"is this locked" for the common case of no claim at all. The holder's claim
document is then read for `allow_subdomains`, `guest_allowlist` and
`contact_hint`. A registry document whose claim is missing or not enforcing is
a divergence (reconciliation reports it); it is still treated as a lock,
because failing closed is the direction this function always errs in. The
legacy collection-group query is deliberately NOT consulted: enforcement waits
for M2 (§7), and a lock that depended on a slow, index-backed scan would be the
wrong thing to make every membership write wait for.
"""

from __future__ import annotations

import re
import time
import unicodedata
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Iterable
from typing import Optional

import idna
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

from app.billing_accounts import _account_ref
from app.idp_policy import DOMAINS_SUBCOLLECTION

logger = get_logger()


# ===========================================================================
# Primitives
# ===========================================================================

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
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")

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


CLAIM_STATUSES = ("pending", "verified", "at_risk", "revoked")

# The statuses in which a claim enforces anything. `at_risk` is one of them:
# the lock rides out the grace period, only auto-join is suspended (§5).
ENFORCING_STATUSES = frozenset({"verified", "at_risk"})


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
        if domain and DOMAIN_RE.match(domain):
            out.add(domain)
    return out


def public_email_domains() -> frozenset:
    """The blocklist in force: the in-code floor, plus whatever config adds."""
    return PUBLIC_EMAIL_DOMAINS | _configured_domains(get_config("PUBLIC_EMAIL_DOMAINS", None))


# ===========================================================================
# Normalisation (§8.1)
# ===========================================================================


def normalize_domain(raw: Any) -> str:
    """A domain as claims store it and lookups compare it: lowercase punycode.

    Trimmed, trailing dot dropped, then IDNA2008 with UTS #46 mapping - so
    `München.DE` and `xn--mnchen-3ya.de` are one domain. The UTS #46 mapping
    already folds compatibility forms (full-width letters, the ideographic full
    stop), so no separate NFKC pass is needed here.
    `encodings.idna` is not used: it implements IDNA2003 and mishandles several
    scripts. Raises ValueError for anything that is not then a valid domain.
    """
    if not isinstance(raw, str):
        raise ValueError("domain must be a string")  # noqa: TRY004 - callers deny on ValueError
    domain = raw.strip().rstrip(".")
    if not domain:
        raise ValueError("domain is empty")
    try:
        domain = idna.encode(domain, uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"{raw!r} is not a valid domain: {exc}") from exc
    domain = domain.lower()
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"{raw!r} is not a valid domain")
    return domain


def normalize_email(raw: Any) -> str:
    """An address as the lock compares it. Raises ValueError if unusable.

    1. Trimmed and NFKC-normalised.
    2. Exactly one `@`, neither side empty, no whitespace.
    3. Local part lowercased - RFC 5321 says it is case-sensitive, no provider
       in this fleet's customer base treats it so, and a lock bypassed by
       holding shift is not a lock.
    4. Plus-addressing stripped: `ginny+ci@` is `ginny@`. A local part that is
       nothing BUT a plus-suffix is refused rather than becoming `@domain`.
    5. Domain through `normalize_domain`.
    """
    if not isinstance(raw, str):
        raise ValueError("email must be a string")  # noqa: TRY004 - callers deny on ValueError
    address = unicodedata.normalize("NFKC", raw).strip()
    if len(address) > MAX_ADDRESS_LENGTH or address.count("@") != 1:
        raise ValueError(f"{raw!r} is not an email address")
    local, _, domain = address.partition("@")
    if not local or not domain or any(ch.isspace() for ch in address):
        raise ValueError(f"{raw!r} is not an email address")
    local = local.lower().split("+", 1)[0]
    if not local:
        raise ValueError(f"{raw!r} has no local part once plus-addressing is removed")
    return f"{local}@{normalize_domain(domain)}"


MAX_ADDRESS_LENGTH = 254


# ===========================================================================
# Whose emails
# ===========================================================================


def _identity_records(db, identity: str) -> list[dict]:
    return [
        snap.to_dict() or {}
        for snap in db.collection("clients").document(identity).collection("identities").stream()
    ]


def identity_emails(db, identity: str) -> list[str]:
    """Every email recorded for `identity`, de-duplicated, in stored order.

    All of them - not the first, as `billing_accounts.identity_email` returns:
    for a lock decision, the first of several is a coin toss (§8.5).

    `clients/{identity}/identities` is register.opteryx's document, read here
    and never written. Confirmed or not, every address counts **for the lock**:
    register.opteryx writes `email_confirmed: false` on every new identity and
    only its confirm-email link flips it, and in production no identity had
    been confirmed when DOM-8 was built. Skipping unconfirmed addresses would
    switch the lock off for everyone. Counting them errs toward the lock
    applying, which only ever refuses more, never admits more. The join is the
    opposite case and asks `confirmed_identity_emails` instead.

    Returned as stored, not normalised: `check_assignment` normalises, and
    refuses an identity with an address it cannot parse rather than dropping it.
    Raises on a read failure; callers must treat that as a denial.
    """
    emails: list[str] = []
    for data in _identity_records(db, identity):
        email = data.get("email")
        if email and email not in emails:
            emails.append(email)
    return emails


def confirmed_identity_emails(db, identity: str) -> list[str]:
    """The addresses `identity` has PROVEN it controls: `email_confirmed: true`.

    What auto-join (DOM-8) requires before placing anyone in an organisation's
    account because of their address (§6.1). The access token carries no email
    and no `email_verified`, and authenticate.opteryx does not record the
    provider's own verified flag, so register.opteryx's confirm-email link is
    the only proof there is. `is True`, not truthiness: a missing flag is not a
    confirmation. Raises on a read failure.
    """
    emails: list[str] = []
    for data in _identity_records(db, identity):
        email = data.get("email")
        if email and data.get("email_confirmed") is True and email not in emails:
            emails.append(email)
    return emails


# ===========================================================================
# The decision (§6.5)
# ===========================================================================


class DomainDenialReason:
    """Stable codes for why a membership write was refused.

    For logs and the audit stream. What the CALLER is shown is
    `denial_body()`, which names no account.
    """

    EMAIL_UNUSABLE = "email_unusable"
    DOMAIN_LOCKED = "domain_locked"
    CONFLICTING_CLAIMS = "conflicting_claims"
    CLAIM_UNAVAILABLE = "claim_unavailable"


# Why an assignment was allowed, in `detail["basis"]`.
BASIS_UNCLAIMED = "unclaimed"
BASIS_EXEMPT = "domain_exempt"
BASIS_GUEST = "guest_allowlist"
BASIS_HOLDER = "holder"
BASIS_OVERRIDE = "override"

# How far up `allow_subdomains` may walk: `a.b.c.d.customer.com` is the deepest
# address considered. Deeper is refused outright (EMAIL_UNUSABLE) rather than
# walked part-way - walking only the first five levels would leave the parent
# claim unread, and a 40-label address would then be a way round the lock.
MAX_WALK = 5


@dataclass(frozen=True)
class AssignmentDecision:
    allowed: bool
    reason: Optional[str] = None
    # Internal: for audit and for the call site's own logic. Never shown to the
    # caller - which organisation holds a domain is not this service's to tell.
    holding_account_id: Optional[str] = None
    claim: Optional[dict] = None
    detail: dict = field(default_factory=dict)

    @property
    def denied(self) -> bool:
        return not self.allowed


def _allow(basis: str, **detail) -> AssignmentDecision:
    return AssignmentDecision(allowed=True, detail={"basis": basis, **detail})


def _deny(reason: str, **kwargs) -> AssignmentDecision:
    return AssignmentDecision(allowed=False, reason=reason, **kwargs)


@dataclass(frozen=True)
class _Lock:
    holder: str
    domain: str
    claim: dict


def _walk(domain: str) -> list[str]:
    """`eu.mail.customer.com` -> [itself, `mail.customer.com`, `customer.com`]."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def find_lock(db, domain: str) -> Optional[_Lock]:
    """The claim that locks addresses in `domain`, or None. Raises on a read failure.

    Most specific first. The domain itself is locked by its own registry
    document; a parent's only if that parent's claim has `allow_subdomains`.
    The blocklist is applied to every level walked, so a claim's
    `allow_subdomains` can never reach a public provider.
    """
    blocked = public_email_domains()
    for depth, candidate in enumerate(_walk(domain)):
        if candidate in blocked:
            continue
        held = db.collection(VERIFIED_DOMAINS_COLLECTION).document(candidate).get()
        if not held.exists:
            continue
        holder = (held.to_dict() or {}).get("account_id")
        if not holder:
            # A registry document naming nobody: unreadable as a lock, and not
            # safe to read as "no lock" either.
            raise RuntimeError(f"verified_domains/{candidate} names no account")
        snap = _account_ref(db, holder).collection(DOMAINS_SUBCOLLECTION).document(candidate).get()
        claim = (snap.to_dict() or {}) if snap.exists else {}
        if depth == 0 or claim.get("allow_subdomains"):
            return _Lock(holder=holder, domain=candidate, claim=claim)
    return None


def _guest_listed(address: str, claim: dict) -> bool:
    """Is `address` (normalised) on the claim's guest allowlist? Both sides are
    normalised, so an entry stored before DOM-6's normaliser still matches."""
    for entry in claim.get("guest_allowlist") or []:
        try:
            if normalize_email(entry) == address:
                return True
        except ValueError:
            continue
    return False


def _override_valid(override: Optional[dict], target_account_id: str, now: int) -> bool:
    """An override for THIS target that has not expired. DOM-11 writes them."""
    if not override:
        return False
    expires_at = override.get("expires_at")
    return (
        override.get("target_account_id") == target_account_id
        and isinstance(expires_at, (int, float))
        and expires_at > now
    )


def check_assignment(
    db,
    emails: Iterable[str] | str,
    target_account_id: str,
    *,
    existing_member: Optional[dict] = None,
    override: Optional[dict] = None,
    now: Optional[int] = None,
) -> AssignmentDecision:
    """May a person with `emails` hold membership of `target_account_id`?

    First match wins (§6.5):

    1. No email, or any email unparseable (or deeper than `MAX_WALK` levels)
       -> deny EMAIL_UNUSABLE. Never allow: an identity whose address cannot
       be read must not slip past the lock for that reason.
    2. `existing_member` is `domain_exempt` (grandfathered, §6.3) -> allow.
    3. For each address, the claim that locks it (`find_lock`). An address on
       that claim's `guest_allowlist` is exempt. No address locked -> allow.
       Any read failing -> deny CLAIM_UNAVAILABLE.
    4. Locked to more than one account (§8.5) -> a valid override allows;
       otherwise deny CONFLICTING_CLAIMS. Which employer wins is not ours to
       guess.
    5. Locked to `target_account_id` -> allow.
    6. A valid `override` for this target -> allow.
    7. Otherwise -> deny DOMAIN_LOCKED.

    Pure apart from its reads: it audits nothing and writes nothing. The call
    site audits with `audit_assignment` and turns a denial into a response with
    `denial_body`.
    """
    now = int(time.time()) if now is None else now
    raw = [emails] if isinstance(emails, str) else list(emails or [])
    if not raw:
        return _deny(DomainDenialReason.EMAIL_UNUSABLE, detail={"problem": "no email"})
    addresses: list[str] = []
    for email in raw:
        try:
            address = normalize_email(email)
        except ValueError:
            return _deny(DomainDenialReason.EMAIL_UNUSABLE, detail={"problem": "unparseable email"})
        if len(_walk(address.partition("@")[2])) > MAX_WALK:
            return _deny(DomainDenialReason.EMAIL_UNUSABLE, detail={"problem": "domain too deep"})
        if address not in addresses:
            addresses.append(address)

    if existing_member and existing_member.get("domain_exempt"):
        return _allow(BASIS_EXEMPT)

    locks: dict[str, _Lock] = {}
    guest = False
    try:
        for address in addresses:
            lock = find_lock(db, address.partition("@")[2])
            if lock is None:
                continue
            if _guest_listed(address, lock.claim):
                guest = True
                continue
            locks.setdefault(lock.holder, lock)
    except Exception as exc:  # noqa: BLE001 - any failure to read is a denial, never a pass
        logger.error(f"domain_claims.check_assignment: claim lookup failed: {exc}")
        return _deny(DomainDenialReason.CLAIM_UNAVAILABLE)

    if not locks:
        return _allow(BASIS_GUEST if guest else BASIS_UNCLAIMED)

    if len(locks) > 1:
        if _override_valid(override, target_account_id, now):
            return _allow(BASIS_OVERRIDE, domains=sorted(lock.domain for lock in locks.values()))
        return _deny(
            DomainDenialReason.CONFLICTING_CLAIMS,
            detail={"domains": sorted(lock.domain for lock in locks.values())},
        )

    lock = next(iter(locks.values()))
    if lock.holder == target_account_id:
        return _allow(BASIS_HOLDER, domain=lock.domain)
    if _override_valid(override, target_account_id, now):
        return _allow(BASIS_OVERRIDE, domain=lock.domain)
    return _deny(
        DomainDenialReason.DOMAIN_LOCKED,
        holding_account_id=lock.holder,
        claim=lock.claim,
        detail={"domain": lock.domain},
    )


def check_identity_assignment(
    db, identity: str, target_account_id: str, **kwargs
) -> AssignmentDecision:
    """`check_assignment` over every email recorded for `identity`.

    The form most call sites want. A failure to read the identity's emails is
    a denial (CLAIM_UNAVAILABLE), never an empty list - which would read as
    "no email" and still deny, but for the wrong reason, and an operator
    chasing a reason code deserves the true one.
    """
    try:
        emails = identity_emails(db, identity)
    except Exception as exc:  # noqa: BLE001
        logger.error(
            f"domain_claims.check_identity_assignment: emails unreadable for {identity}: {exc}"
        )
        return _deny(DomainDenialReason.CLAIM_UNAVAILABLE)
    return check_assignment(db, emails, target_account_id, **kwargs)


# ===========================================================================
# What the caller sees, and what the audit stream records
# ===========================================================================

# Worded for the person themselves (sign-up, accepting an invite) ...
_DENIAL_MESSAGES = {
    DomainDenialReason.DOMAIN_LOCKED: (
        "Accounts for {domain} are managed by your organisation. "
        "Ask an administrator to invite you."
    ),
    DomainDenialReason.CONFLICTING_CLAIMS: (
        "Your email addresses belong to more than one organisation's managed "
        "domains. Contact support to resolve which account you belong to."
    ),
    DomainDenialReason.EMAIL_UNUSABLE: (
        "We could not read a usable email address for your sign-in, so we "
        "cannot tell whether your organisation manages it."
    ),
    DomainDenialReason.CLAIM_UNAVAILABLE: "Please try again in a moment.",
}

# ... and for an administrator adding somebody else (§6.2's invite, a genesis
# grant). Still names the domain and never the organisation holding it.
_DENIAL_MESSAGES_OTHER = {
    DomainDenialReason.DOMAIN_LOCKED: (
        "Accounts for {domain} are managed by another organisation; "
        "its administrators must invite this person."
    ),
    DomainDenialReason.CONFLICTING_CLAIMS: (
        "This person's email addresses belong to more than one organisation's "
        "managed domains. Contact support."
    ),
    DomainDenialReason.EMAIL_UNUSABLE: (
        "We could not read a usable email address for this person, so we "
        "cannot tell whether an organisation manages it."
    ),
    DomainDenialReason.CLAIM_UNAVAILABLE: "Please try again in a moment.",
}


def denial_body(decision: AssignmentDecision, *, about_someone_else: bool = False) -> dict:
    """The error body a call site returns for a denial (§6.5).

    Names the domain, never the account holding it. `contact` is the claim's
    `contact_hint` - an address the holder chose to publish - and is omitted
    when unset. `about_someone_else` picks the wording for a caller acting on
    another identity rather than themselves.
    """
    if decision.allowed:
        raise ValueError("an allowed decision has no denial body")
    domain = decision.detail.get("domain", "your domain")
    messages = _DENIAL_MESSAGES_OTHER if about_someone_else else _DENIAL_MESSAGES
    body = {
        "error": decision.reason,
        "message": messages[decision.reason].format(domain=domain),
    }
    contact = (decision.claim or {}).get("contact_hint")
    if decision.reason == DomainDenialReason.DOMAIN_LOCKED and contact:
        body["contact"] = contact
    return body


def audit_assignment(
    decision: AssignmentDecision,
    *,
    actor: str,
    identity: str,
    target_account_id: str,
) -> None:
    """Audit what deserves it: every denial, and every use of an override.

    Field names follow `domains.py`'s events (actor, account_id, domain,
    timestamp). An allow on any other basis is not audited - it is the ordinary
    case, and a guest-list allow is already accountable through the
    `domain.policy_changed` event that put the address on the list.
    """
    if decision.allowed and decision.detail.get("basis") != BASIS_OVERRIDE:
        return
    payload = {
        "event": "domain.override_used" if decision.allowed else "domain.assignment_blocked",
        "actor": actor,
        "identity": identity,
        "account_id": target_account_id,
        "timestamp": int(time.time()),
        **decision.detail,
    }
    if not decision.allowed:
        payload["reason"] = decision.reason
        payload["holding_account_id"] = decision.holding_account_id
    logger.audit(payload)

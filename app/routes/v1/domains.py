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
"""

import hashlib
import hmac
import re
import time
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import status
from pydantic import BaseModel

from app.auth.deps import extract_identity_and_scopes_from_claims
from app.auth.deps import require_bearer_token
from app.billing_accounts import _account_ref
from app.billing_accounts import _member_ref
from app.core import _get_firestore_client
from app.idp_policy import DOMAINS_SUBCOLLECTION
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

router = APIRouter(tags=["Domains"])

TXT_RECORD_PREFIX = "opteryx-domain-verification"

# Rejects the obvious nonsense (schemes, paths, ports, bare TLDs) without
# pretending to be a full public-suffix implementation. The DNS lookup is the
# real gate; this is here so an obviously malformed claim fails at the point
# the operator can still see why.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)

# Domains nobody may claim: verifying one would let an account capture every
# consumer sign-up on that provider.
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


class DomainClaimRequest(BaseModel):
    domain: str


def _normalize_domain(raw: str) -> str:
    domain = (raw or "").strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if not domain or not _DOMAIN_RE.match(domain):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{raw!r} is not a valid domain name",
        )
    if domain in PUBLIC_EMAIL_DOMAINS:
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
    return {
        "domain": domain,
        "verified": bool(data.get("verified")),
        "verified_at": data.get("verified_at"),
        "claimed_at": data.get("claimed_at"),
        "claimed_by": data.get("claimed_by"),
        "record_name": f"{TXT_RECORD_PREFIX}.{domain}",
        "record_value": _verification_token(account_id, domain),
    }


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
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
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
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    existing_snap = _domains_collection(db, account_id).document(domain).get()
    if existing_snap.exists:
        return _domain_out(domain, existing_snap.to_dict() or {}, account_id)

    holder = _find_verified_holder(db, domain)
    if holder and holder != account_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="this domain is already verified by another account",
        )

    doc = {
        "domain": domain,
        "verified": False,
        "verified_at": None,
        "claimed_at": int(time.time()),
        "claimed_by": identity,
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
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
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

    holder = _find_verified_holder(db, domain)
    if holder and holder != account_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="this domain is already verified by another account",
        )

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

    updates = {"verified": True, "verified_at": int(time.time())}
    ref.update(updates)
    logger.audit(
        {
            "event": "domain.verified",
            "actor": identity,
            "account_id": account_id,
            "domain": domain,
            "timestamp": int(time.time()),
        }
    )
    return _domain_out(domain, {**data, **updates}, account_id)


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
    """
    identity, _ = extract_identity_and_scopes_from_claims(claims)
    domain = _normalize_domain(domain)
    db = _get_firestore_client(database=get_config("ACCOUNTS_FIRESTORE_DATABASE", "(default)"))
    _get_account_or_404(db, account_id)
    _require_billing_admin(db, account_id, identity)

    ref = _domains_collection(db, account_id).document(domain)
    if not ref.get().exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="domain not found")
    ref.delete()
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

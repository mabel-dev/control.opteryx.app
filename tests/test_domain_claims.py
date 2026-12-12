"""`app/domain_claims.py` - normalisation and the single enforcement point.

docs/design/domain-locking.md §6.5, §8 and §11.1-11.2. `check_assignment` is
what every membership write will ask (DOM-7); nothing calls it yet, which is
why it can be pinned this hard before it changes anyone's day.

Several assertions are about failing CLOSED - an unparseable email, an
unreadable claim. Each says so in a comment, because each is exactly the kind of
line a later refactor "simplifies" into an allow, silently switching the lock
off for everyone it covers.
"""

import pytest

from app import domain_claims as dc
from app.domain_claims import DomainDenialReason as R

from tests.fakes import FakeFirestore

T0 = 1_800_000_000


@pytest.fixture
def db():
    return FakeFirestore()


def _lock(db, domain, account, status_="verified", register=True, **claim):
    """`account` holds `domain` verified: its claim document and registry entry."""
    db.seed(
        f"billing_accounts/{account}/domains/{domain}",
        {"domain": domain, "status": status_, **dc.claim_defaults(), **claim},
    )
    if register:
        db.seed(
            f"verified_domains/{domain}",
            {"account_id": account, "domain": domain, "verified_at": 1},
        )


def _check(db, emails, target="acct1", **kwargs):
    return dc.check_assignment(db, emails, target, now=T0, **kwargs)


# ---------------------------------------------------------------------------
# normalize_domain / normalize_email (§8.1, §11.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("customer.com", "customer.com"),
        ("Customer.COM", "customer.com"),
        ("  customer.com.  ", "customer.com"),
        ("münchen.de", "xn--mnchen-3ya.de"),
        ("MÜNCHEN.DE", "xn--mnchen-3ya.de"),
        ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
        ("ｃｕｓｔｏｍｅｒ.com", "customer.com"),  # fullwidth, folded by NFKC
        ("mail.eu.customer.com", "mail.eu.customer.com"),
    ],
)
def test_normalize_domain(raw, expected):
    assert dc.normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw", ["", "   ", "com", "-bad.com", "a..b", "http://x.com", "a b.com", None, 42]
)
def test_normalize_domain_refuses(raw):
    with pytest.raises(ValueError):
        dc.normalize_domain(raw)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("ginny@customer.com", "ginny@customer.com"),
        ("GINNY@CUSTOMER.COM", "ginny@customer.com"),
        ("  ginny@customer.com \n", "ginny@customer.com"),
        ("ginny+ci@customer.com", "ginny@customer.com"),
        ("ginny+a+b@customer.com", "ginny@customer.com"),
        ("ginny@customer.com.", "ginny@customer.com"),
        ("ginny@münchen.de", "ginny@xn--mnchen-3ya.de"),
        ("ginny@xn--mnchen-3ya.de", "ginny@xn--mnchen-3ya.de"),
        ("ｇｉｎｎｙ@customer.com", "ginny@customer.com"),  # full-width local part, NFKC
        ("ginny@customer。com", "ginny@customer.com"),  # ideographic full stop
    ],
)
def test_normalize_email(raw, expected):
    assert dc.normalize_email(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "ginny",
        "ginny@",
        "@customer.com",
        "+ci@customer.com",
        "a@b@customer.com",
        "gin ny@customer.com",
        "ginny@customer",
        "x" * 250 + "@customer.com",
        None,
    ],
)
def test_normalize_email_refuses(raw):
    with pytest.raises(ValueError):
        dc.normalize_email(raw)


# ---------------------------------------------------------------------------
# check_assignment: the claim states (§11.1)
# ---------------------------------------------------------------------------


def test_no_claim_allows(db):
    """The overwhelmingly common answer, asserted first."""
    decision = _check(db, "ginny@customer.com")
    assert decision.allowed
    assert decision.detail["basis"] == dc.BASIS_UNCLAIMED


@pytest.mark.parametrize("status_", ["pending", "revoked"])
def test_a_claim_that_does_not_enforce_has_no_registry_entry_and_allows(db, status_):
    _lock(db, "customer.com", "acct9", status_=status_, register=False)
    assert _check(db, "ginny@customer.com").allowed


def test_an_at_risk_claim_still_locks(db):
    """The lock outlives a missing TXT record (§5). Auto-join stopping is the
    other half, not visible from here (§11.5)."""
    _lock(db, "customer.com", "acct9", status_="at_risk")
    assert _check(db, "ginny@customer.com").reason == R.DOMAIN_LOCKED


def test_the_holder_may_add_its_own_people(db):
    _lock(db, "customer.com", "acct1")
    decision = _check(db, "ginny@customer.com", target="acct1")
    assert decision.allowed
    assert decision.detail == {"basis": dc.BASIS_HOLDER, "domain": "customer.com"}


def test_another_account_is_refused_and_told_nothing_about_who(db):
    _lock(db, "customer.com", "acct9", contact_hint="it-help@customer.com")
    decision = _check(db, "ginny@customer.com", target="acct1")

    assert decision.denied
    assert decision.reason == R.DOMAIN_LOCKED
    assert decision.holding_account_id == "acct9"  # internal, for audit
    body = dc.denial_body(decision)
    # A disclosure property, not an implementation detail: the caller learns
    # the domain is managed, and an address the holder chose to publish -
    # never which account holds it.
    assert "acct9" not in repr(body)
    assert body == {
        "error": "domain_locked",
        "message": (
            "Accounts for customer.com are managed by your organisation. "
            "Ask an administrator to invite you."
        ),
        "contact": "it-help@customer.com",
    }


def test_the_denial_has_no_contact_when_the_holder_published_none(db):
    _lock(db, "customer.com", "acct9")
    assert "contact" not in dc.denial_body(_check(db, "ginny@customer.com"))


def test_a_registry_entry_with_no_claim_behind_it_still_locks(db):
    """A divergence (reconciliation reports it). Read as a lock: this function
    errs closed."""
    db.seed("verified_domains/customer.com", {"account_id": "acct9", "domain": "customer.com"})
    assert _check(db, "ginny@customer.com").reason == R.DOMAIN_LOCKED


def test_a_claim_document_alone_without_the_registry_does_not_lock(db):
    """The registry decides. Enforcement must not be switched on before M2 has
    built it (§7) - this is the reason why."""
    _lock(db, "customer.com", "acct9", register=False)
    assert _check(db, "ginny@customer.com").allowed


# ---------------------------------------------------------------------------
# Grandfathering, guests, overrides
# ---------------------------------------------------------------------------


def test_a_grandfathered_member_is_allowed(db):
    _lock(db, "customer.com", "acct9")
    decision = _check(db, "ginny@customer.com", existing_member={"domain_exempt": True})
    assert decision.allowed
    assert decision.detail["basis"] == dc.BASIS_EXEMPT


@pytest.mark.parametrize(
    "listed,address",
    [
        pytest.param("ginny@customer.com", "ginny@customer.com", id="exact"),
        pytest.param("ginny@customer.com", "Ginny+x@Customer.com", id="address-side-normalised"),
        pytest.param("ginny+x@customer.com", "ginny@customer.com", id="list-side-normalised"),
    ],
)
def test_a_guest_listed_address_is_allowed(db, listed, address):
    _lock(db, "customer.com", "acct9", guest_allowlist=[listed])
    decision = _check(db, address)
    assert decision.allowed
    assert decision.detail["basis"] == dc.BASIS_GUEST


def test_another_address_in_the_domain_is_not_a_guest(db):
    _lock(db, "customer.com", "acct9", guest_allowlist=["contractor@customer.com"])
    assert _check(db, "ginny@customer.com").reason == R.DOMAIN_LOCKED


def test_a_valid_override_allows(db):
    _lock(db, "customer.com", "acct9")
    override = {"target_account_id": "acct1", "expires_at": T0 + 60}
    decision = _check(db, "ginny@customer.com", override=override)
    assert decision.allowed
    assert decision.detail["basis"] == dc.BASIS_OVERRIDE


@pytest.mark.parametrize(
    "override",
    [
        pytest.param({"target_account_id": "acct1", "expires_at": T0}, id="expired"),
        pytest.param({"target_account_id": "acct2", "expires_at": T0 + 60}, id="other-target"),
        pytest.param({"target_account_id": "acct1"}, id="no-expiry"),
        pytest.param({}, id="empty"),
    ],
)
def test_an_invalid_override_does_not(db, override):
    _lock(db, "customer.com", "acct9")
    assert _check(db, "ginny@customer.com", override=override).reason == R.DOMAIN_LOCKED


# ---------------------------------------------------------------------------
# Subdomains (§8.2)
# ---------------------------------------------------------------------------


def test_without_allow_subdomains_a_subdomain_is_not_covered(db):
    _lock(db, "customer.com", "acct9")
    assert _check(db, "ginny@mail.customer.com").allowed


def test_with_allow_subdomains_it_is(db):
    _lock(db, "customer.com", "acct9", allow_subdomains=True)
    decision = _check(db, "ginny@eu.mail.customer.com")
    assert decision.reason == R.DOMAIN_LOCKED
    assert decision.detail["domain"] == "customer.com"


def test_a_subdomains_own_claim_beats_the_parents(db):
    """A subsidiary with its own billing account is the case for this."""
    _lock(db, "customer.com", "acct9", allow_subdomains=True)
    _lock(db, "eu.customer.com", "acct1")
    assert _check(db, "ginny@eu.customer.com", target="acct1").allowed
    assert _check(db, "ginny@eu.customer.com", target="acct9").reason == R.DOMAIN_LOCKED


def test_a_subdomain_claim_without_wildcard_does_not_shadow_a_parent_wildcard(db):
    """`mail.customer.com` claimed exactly does not cover `eu.mail.customer.com`;
    the parent's `allow_subdomains` does."""
    _lock(db, "customer.com", "acct9", allow_subdomains=True)
    _lock(db, "mail.customer.com", "acct1")
    decision = _check(db, "ginny@eu.mail.customer.com", target="acct1")
    assert decision.reason == R.DOMAIN_LOCKED
    assert decision.holding_account_id == "acct9"


def test_walking_never_reaches_a_blocklisted_parent(db):
    """Even if somebody holds `gmail.com` in the registry - which claim and
    verify refuse - a subdomain address is not walked up to it."""
    _lock(db, "gmail.com", "acct9", allow_subdomains=True)
    assert _check(db, "ginny@corp.gmail.com").allowed
    assert _check(db, "ginny@gmail.com").allowed


def test_the_walk_reads_at_most_five_levels(db, monkeypatch):
    reads = []
    real = db.collection

    def _counting(name):
        if name == "verified_domains":
            reads.append(name)
        return real(name)

    monkeypatch.setattr(db, "collection", _counting)
    assert _check(db, "ginny@a.b.c.d.customer.com").allowed
    assert len(reads) == dc.MAX_WALK


def test_an_address_deeper_than_the_walk_is_refused_not_half_walked(db):
    """Fail closed. Walking only the first five levels of a deeper address would
    never read the parent claim, and a long address would be a way round it."""
    _lock(db, "customer.com", "acct9", allow_subdomains=True)
    decision = _check(db, "ginny@a.b.c.d.e.customer.com")
    assert decision.reason == R.EMAIL_UNUSABLE


# ---------------------------------------------------------------------------
# Failing closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("emails", [None, [], "", "not-an-email", ["ok@customer.com", "a@b@c.com"]])
def test_no_usable_email_is_refused_never_allowed(db, emails):
    """Fail closed. Allowing here would switch the lock off for every identity
    whose address we cannot read - exactly the ones least accounted for."""
    assert _check(db, emails).reason == R.EMAIL_UNUSABLE


def test_a_claim_that_cannot_be_read_is_refused_never_allowed(db, monkeypatch):
    """Fail closed. A membership write is rare and retryable; letting one through
    because a lookup blipped is a lock that is silently off."""

    def _down(name):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(db, "collection", _down)
    assert _check(db, "ginny@customer.com").reason == R.CLAIM_UNAVAILABLE


def test_a_registry_entry_naming_nobody_is_refused(db):
    db.seed("verified_domains/customer.com", {"domain": "customer.com"})
    assert _check(db, "ginny@customer.com").reason == R.CLAIM_UNAVAILABLE


# ---------------------------------------------------------------------------
# Several emails (§8.5)
# ---------------------------------------------------------------------------


def test_any_locked_address_applies_the_lock(db):
    _lock(db, "customer.com", "acct9")
    assert _check(db, ["ginny@gmail.com", "ginny@customer.com"]).reason == R.DOMAIN_LOCKED


def test_addresses_locked_to_two_accounts_conflict_even_for_one_of_them(db):
    _lock(db, "customer.com", "acct1")
    _lock(db, "partner.org", "acct9")
    decision = _check(db, ["ginny@customer.com", "ginny@partner.org"], target="acct1")
    assert decision.reason == R.CONFLICTING_CLAIMS
    assert decision.detail["domains"] == ["customer.com", "partner.org"]
    assert "acct9" not in repr(dc.denial_body(decision))


def test_a_valid_override_resolves_a_conflict(db):
    _lock(db, "customer.com", "acct1")
    _lock(db, "partner.org", "acct9")
    override = {"target_account_id": "acct1", "expires_at": T0 + 60}
    assert _check(db, ["ginny@customer.com", "ginny@partner.org"], override=override).allowed


def test_two_addresses_in_the_same_account_are_not_a_conflict(db):
    _lock(db, "customer.com", "acct1")
    _lock(db, "customer.co.uk", "acct1")
    assert _check(db, ["ginny@customer.com", "ginny@customer.co.uk"]).allowed


def test_a_guest_address_does_not_count_towards_a_conflict(db):
    _lock(db, "customer.com", "acct1")
    _lock(db, "partner.org", "acct9", guest_allowlist=["ginny@partner.org"])
    assert _check(db, ["ginny@customer.com", "ginny@partner.org"]).allowed


# ---------------------------------------------------------------------------
# identity_emails and check_identity_assignment
# ---------------------------------------------------------------------------


def _identity(db, identity, *docs):
    for i, doc in enumerate(docs):
        db.seed(f"clients/{identity}/identities/id{i}", doc)


def test_identity_emails_returns_every_address_not_the_first(db):
    _identity(
        db,
        "ginny",
        {"email": "ginny@gmail.com", "provider": "google"},
        {"email": "ginny@customer.com", "provider": "microsoft"},
        {"email": "ginny@gmail.com", "provider": "github"},
        {"provider": "github"},
    )
    assert dc.identity_emails(db, "ginny") == ["ginny@gmail.com", "ginny@customer.com"]


def test_the_lock_counts_unconfirmed_addresses(db):
    """Every production identity is `email_confirmed: false` - skipping those
    would switch the lock off for everyone. Counting them only ever refuses
    more."""
    _identity(
        db,
        "ginny",
        {"email": "ginny@customer.com", "email_confirmed": False},
        {"email": "ginny@gmail.com"},
    )
    assert dc.identity_emails(db, "ginny") == ["ginny@customer.com", "ginny@gmail.com"]


def test_confirmed_identity_emails_needs_the_flag_true_not_merely_present(db):
    _identity(
        db,
        "ginny",
        {"email": "ginny@customer.com", "email_confirmed": True},
        {"email": "ginny@partner.org", "email_confirmed": False},
        {"email": "ginny@gmail.com"},
        {"email": "ginny@other.org", "email_confirmed": "yes"},
    )
    assert dc.confirmed_identity_emails(db, "ginny") == ["ginny@customer.com"]


def test_check_identity_assignment_reads_every_address(db):
    _lock(db, "customer.com", "acct9")
    _identity(db, "ginny", {"email": "ginny@gmail.com"}, {"email": "ginny@customer.com"})
    assert dc.check_identity_assignment(db, "ginny", "acct1", now=T0).reason == R.DOMAIN_LOCKED


def test_an_identity_with_no_email_is_refused(db):
    assert dc.check_identity_assignment(db, "ghost", "acct1", now=T0).reason == R.EMAIL_UNUSABLE


def test_unreadable_identity_emails_are_refused_with_the_true_reason(db, monkeypatch):
    def _down(name):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(db, "collection", _down)
    assert dc.check_identity_assignment(db, "ginny", "acct1", now=T0).reason == R.CLAIM_UNAVAILABLE


# ---------------------------------------------------------------------------
# denial_body and audit_assignment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", [R.EMAIL_UNUSABLE, R.CONFLICTING_CLAIMS, R.CLAIM_UNAVAILABLE])
def test_every_denial_has_a_body_with_its_code(reason):
    body = dc.denial_body(dc.AssignmentDecision(allowed=False, reason=reason))
    assert body["error"] == reason
    assert body["message"]
    assert "contact" not in body


def test_an_allow_has_no_denial_body():
    with pytest.raises(ValueError):
        dc.denial_body(dc.AssignmentDecision(allowed=True))


@pytest.fixture
def audits(monkeypatch):
    captured = []
    monkeypatch.setattr(dc.logger, "audit", captured.append)
    return captured


def test_a_denial_is_audited_with_the_holder(db, audits):
    _lock(db, "customer.com", "acct9")
    decision = _check(db, "ginny@customer.com")
    dc.audit_assignment(decision, actor="alice", identity="ginny", target_account_id="acct1")

    assert len(audits) == 1
    event = audits[0]
    assert event["event"] == "domain.assignment_blocked"
    assert event["reason"] == R.DOMAIN_LOCKED
    assert event["holding_account_id"] == "acct9"
    assert event["account_id"] == "acct1"
    assert event["identity"] == "ginny"
    assert event["actor"] == "alice"
    assert event["domain"] == "customer.com"
    assert isinstance(event["timestamp"], int)


def test_an_override_is_audited(db, audits):
    _lock(db, "customer.com", "acct9")
    decision = _check(
        db, "ginny@customer.com", override={"target_account_id": "acct1", "expires_at": T0 + 1}
    )
    dc.audit_assignment(decision, actor="alice", identity="ginny", target_account_id="acct1")
    assert [e["event"] for e in audits] == ["domain.override_used"]
    assert "reason" not in audits[0]


@pytest.mark.parametrize(
    "basis", [dc.BASIS_UNCLAIMED, dc.BASIS_HOLDER, dc.BASIS_GUEST, dc.BASIS_EXEMPT]
)
def test_an_ordinary_allow_is_not_audited(audits, basis):
    dc.audit_assignment(
        dc.AssignmentDecision(allowed=True, detail={"basis": basis}),
        actor="alice",
        identity="ginny",
        target_account_id="acct1",
    )
    assert audits == []

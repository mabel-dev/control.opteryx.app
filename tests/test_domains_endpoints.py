"""Tests for `app/routes/v1/domains.py` - `/v1/accounts/{id}/domains`.

The routes as they stand today, before docs/design/domain-locking.md changes
any of them. Everything later in that plan edits this module - the claim
document's shape, a transactional verify, DELETE becoming a revoke - and this
file exists so that each of those edits changes a test on purpose rather than a
behaviour by accident.

Same pattern as `test_members_endpoints.py`: mount the router on a small
self-contained app and fake out Firestore with `tests/fakes.py`. DNS is never
touched - `_lookup_txt_records` exists precisely so it can be replaced here.
"""

import copy

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import app.routes.v1.domains as domains_routes
from app import domain_claims
from app.auth.deps import require_bearer_token

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(domains_routes.router)

client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(domains_routes, "_get_firestore_client", firestore_client_double(fake))
    return fake


@pytest.fixture
def as_caller():
    """Sign in as `identity`. These routes read nothing from the token but the
    subject, so nothing else is set."""

    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


class _FakeDNS:
    """Stand-in for `_lookup_txt_records`: set `records` or `error`, read `calls`."""

    def __init__(self):
        self.records = []
        self.error = None
        self.calls = []

    def __call__(self, domain):
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return list(self.records)


@pytest.fixture
def dns(monkeypatch):
    fake = _FakeDNS()
    monkeypatch.setattr(domains_routes, "_lookup_txt_records", fake)
    return fake


@pytest.fixture
def audit_events(monkeypatch):
    """`domain.*` payloads passed to `logger.audit()`.

    The field names are a contract with xb500.opteryx's log transforms, the
    same arrangement `test_access_policy_endpoints.py` asserts for `policy.*`,
    so tests check the payload rather than merely that audit was called.
    """
    captured = []

    def _capture(payload):
        if str(payload.get("event", "")).startswith("domain."):
            captured.append(payload)

    monkeypatch.setattr(domains_routes.logger, "audit", _capture)
    return captured


def _seed_account(db, account_id="acct1"):
    db.seed(
        f"billing_accounts/{account_id}", {"name": "Acme Corp", "status": "active", "plan": "free"}
    )


def _seed_member(db, account_id, identity, role="billing_admin", status_="active"):
    db.seed(
        f"billing_accounts/{account_id}/members/{identity}",
        {"identity": identity, "role": role, "status": status_},
    )


def _seed_claim(db, account_id, domain, verified=False):
    doc = {
        "domain": domain,
        "verified": verified,
        "verified_at": 1_700_000_000 if verified else None,
        "claimed_at": 1_699_000_000,
        "claimed_by": "someone",
    }
    db.seed(f"billing_accounts/{account_id}/domains/{domain}", doc)
    return doc


def _stored_claim(db, account_id, domain):
    return db._store.get(f"billing_accounts/{account_id}/domains/{domain}")


def _token(account_id, domain):
    return domains_routes._verification_token(account_id, domain)


# ---------------------------------------------------------------------------
# Claim and verify
# ---------------------------------------------------------------------------


def test_claim_returns_the_txt_record_to_publish(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains", json={"domain": "Customer.COM"})
    assert r.status_code == 201
    body = r.json()
    assert body["domain"] == "customer.com"
    assert body["verified"] is False
    assert body["record_name"] == "opteryx-domain-verification.customer.com"
    assert body["record_value"]


def test_claim_is_idempotent_and_token_is_stable(db, as_caller):
    """An operator who claims twice must not find the record they already
    published no longer matches."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    first = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    second = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    assert first["record_value"] == second["record_value"]


def test_token_differs_per_account(db, as_caller):
    """Possession of the record has to prove control *by this account*, not
    merely that somebody ran the endpoint."""
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct2", "alice")
    as_caller("alice")

    a = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    b = client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"}).json()
    assert a["record_value"] != b["record_value"]


def test_public_email_domains_cannot_be_claimed(db, as_caller):
    """Verifying gmail.com would let an account capture every consumer
    sign-up on that provider."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains", json={"domain": "gmail.com"})
    assert r.status_code == 400
    assert "public email provider" in r.json()["detail"]


@pytest.mark.parametrize("bad", ["not a domain", "http://customer.com", "customer", ""])
def test_malformed_domains_rejected(db, as_caller, bad):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")
    assert client.post("/v1/accounts/acct1/domains", json={"domain": bad}).status_code == 400


def test_verify_succeeds_when_record_matches(db, as_caller, monkeypatch):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    claimed = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    monkeypatch.setattr(
        domains_routes, "_lookup_txt_records", lambda domain: [claimed["record_value"]]
    )

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    assert r.json()["verified"] is True
    assert db._store["billing_accounts/acct1/domains/customer.com"]["verified"] is True


def test_verify_rejects_a_token_minted_for_another_account(db, as_caller, monkeypatch):
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct2", "alice")
    as_caller("alice")

    other = client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"}).json()
    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    monkeypatch.setattr(
        domains_routes, "_lookup_txt_records", lambda domain: [other["record_value"]]
    )

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "record_not_found"


def test_missing_record_and_dns_failure_are_reported_differently(db, as_caller, monkeypatch):
    """ "We resolved it and it is not there" is a cue to publish the record;
    "we could not resolve this" is a cue to wait. Collapsing both is how
    domain verification gets a reputation for being flaky."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")
    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})

    monkeypatch.setattr(domains_routes, "_lookup_txt_records", lambda domain: ["something-else"])
    missing = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert missing.json()["detail"]["error"] == "record_not_found"

    def _boom(domain):
        raise RuntimeError("NXDOMAIN")

    monkeypatch.setattr(domains_routes, "_lookup_txt_records", _boom)
    failed = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert failed.json()["detail"]["error"] == "dns_lookup_failed"


def test_cannot_claim_a_domain_verified_by_another_account(db, as_caller):
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct2", "alice")
    db.seed(
        "billing_accounts/acct1/domains/customer.com",
        {"domain": "customer.com", "verified": True},
    )
    as_caller("alice")

    r = client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"})
    assert r.status_code == 409
    # The code the Billing page words this refusal from; and a message for
    # everyone else.
    assert r.json()["detail"] == {
        "error": "domain_held_by_another_account",
        "message": "Another billing account has already verified this domain.",
    }


def test_unverified_claim_elsewhere_is_not_an_obstacle(db, as_caller):
    """A claim proves nothing, so it must not reserve the name."""
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct2", "alice")
    db.seed(
        "billing_accounts/acct1/domains/customer.com",
        {"domain": "customer.com", "verified": False},
    )
    as_caller("alice")

    assert (
        client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"}).status_code
        == 201
    )


def test_domains_require_billing_admin(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "bob", role="member")
    as_caller("bob")
    assert client.get("/v1/accounts/acct1/domains").status_code == 403


# ---------------------------------------------------------------------------
# Who may call what
# ---------------------------------------------------------------------------

# Every route, as (method, path, body). Authorisation runs before any of them
# looks at the claim, so none needs the domain to exist to reach its refusal.
ROUTES = [
    pytest.param("GET", "/v1/accounts/{account}/domains", None, id="list"),
    pytest.param("POST", "/v1/accounts/{account}/domains", {"domain": "customer.com"}, id="claim"),
    pytest.param("POST", "/v1/accounts/{account}/domains/customer.com/verify", None, id="verify"),
    pytest.param("DELETE", "/v1/accounts/{account}/domains/customer.com", None, id="release"),
    pytest.param(
        "PATCH", "/v1/accounts/{account}/domains/customer.com", {"auto_join": True}, id="policy"
    ),
]


def _call(method, path, body, account="acct1"):
    return client.request(method, path.format(account=account), json=body)


@pytest.mark.parametrize("method,path,body", ROUTES)
def test_a_plain_member_is_forbidden_on_every_route(db, as_caller, dns, method, path, body):
    _seed_account(db)
    _seed_member(db, "acct1", "bob", role="member")
    _seed_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)
    as_caller("bob")

    r = _call(method, path, body)
    assert r.status_code == 403
    assert r.json()["detail"] == "billing_admin role required"
    assert db._store == before
    assert dns.calls == []


@pytest.mark.parametrize("method,path,body", ROUTES)
def test_a_non_member_cannot_tell_the_account_exists(db, as_caller, dns, method, path, body):
    """An outsider gets exactly what they would get for an account that does not
    exist. Anything else lets a caller probe account ids - and, on verify and
    release, learn which domains an account holds."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    before = copy.deepcopy(db._store)
    as_caller("mallory")

    real = _call(method, path, body, account="acct1")
    ghost = _call(method, path, body, account="no-such-account")
    assert real.status_code == ghost.status_code == 404
    assert real.json() == ghost.json()
    assert db._store == before
    assert dns.calls == []


@pytest.mark.parametrize("method,path,body", ROUTES)
def test_a_pending_billing_admin_is_not_yet_an_admin(db, as_caller, dns, method, path, body):
    """An invite carries a role before it is accepted. It confers nothing until
    then - otherwise inviting someone is the same as granting them access."""
    _seed_account(db)
    _seed_member(db, "acct1", "carol", role="billing_admin", status_="pending")
    _seed_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)
    as_caller("carol")

    assert _call(method, path, body).status_code == 404
    assert db._store == before


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


def test_list_reports_each_claim_with_its_state(db, as_caller):
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    _seed_claim(db, "acct1", "example.org")
    _seed_claim(db, "acct2", "other.com", verified=True)
    as_caller("alice")

    r = client.get("/v1/accounts/acct1/domains")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 2
    by_domain = {d["domain"]: d for d in body["domains"]}
    assert set(by_domain) == {"customer.com", "example.org"}, "another account's claim leaked in"

    assert by_domain["customer.com"]["verified"] is True
    assert by_domain["customer.com"]["verified_at"] == 1_700_000_000
    assert by_domain["example.org"]["verified"] is False
    assert by_domain["example.org"]["verified_at"] is None
    for domain, entry in by_domain.items():
        # The record is reported on every listing, verified or not, so an
        # operator can see what has to stay published.
        assert entry["record_name"] == f"opteryx-domain-verification.{domain}"
        assert entry["record_value"] == _token("acct1", domain)


def test_list_is_empty_for_an_account_with_no_claims(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    assert client.get("/v1/accounts/acct1/domains").json() == {"domains": [], "count": 0}


# ---------------------------------------------------------------------------
# Claim
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw", ["*.customer.com", "customer.com.", "  customer.com  ", "CUSTOMER.COM"]
)
def test_claim_normalises_the_domain(db, as_caller, raw):
    """One domain, one document. Spellings that name the same domain must not
    produce separate claims - each would need verifying, and each would be a
    separate thing for `_find_verified_holder` to disagree about."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains", json={"domain": raw})
    assert r.status_code == 201
    assert r.json()["domain"] == "customer.com"
    assert _stored_claim(db, "acct1", "customer.com") is not None


def test_claim_records_who_claimed_it_and_starts_unverified(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    stored = _stored_claim(db, "acct1", "customer.com")
    assert stored["claimed_by"] == "alice"
    assert isinstance(stored["claimed_at"], int)
    assert stored["verified"] is False
    assert stored["verified_at"] is None


def test_reclaiming_a_verified_domain_keeps_it_verified(db, as_caller):
    """Re-claiming is how an operator gets the TXT record back. Doing so must not
    quietly reset the verification it is being looked up to maintain.

    201 rather than 200 even though nothing was created: that is the route's
    declared status, and a client may be branching on it.
    """
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    seeded = _seed_claim(db, "acct1", "customer.com", verified=True)
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    assert r.status_code == 201
    assert r.json()["verified"] is True
    assert _stored_claim(db, "acct1", "customer.com") == seeded


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------


def test_verifying_an_unclaimed_domain_is_404(db, as_caller, dns):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 404
    assert r.json()["detail"] == "domain has not been claimed"
    assert dns.calls == []


def test_verifying_twice_does_not_look_at_dns_again(db, as_caller, dns):
    """A verified claim stays verified through a repeat call - and keeps its
    original `verified_at`, which is the date it was proven, not the date
    someone last pressed the button."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    assert r.json()["verified"] is True
    assert r.json()["verified_at"] == 1_700_000_000
    assert dns.calls == []


def test_verify_refuses_once_another_account_holds_the_domain(db, as_caller, dns):
    """Even with a correct record published. acct2's claim predates acct1's
    verification, so the claim-time 409 never fired; this is the check that
    catches it. It runs before DNS, so a valid record cannot get past it."""
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct2", "bob")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    _seed_claim(db, "acct2", "customer.com")
    dns.records = [_token("acct2", "customer.com")]
    as_caller("bob")

    r = client.post("/v1/accounts/acct2/domains/customer.com/verify")
    assert r.status_code == 409
    assert dns.calls == []
    assert _stored_claim(db, "acct2", "customer.com")["verified"] is False


def test_one_matching_record_among_several_is_enough(db, as_caller, dns):
    """A domain's TXT records are shared with SPF, other vendors' verification
    tokens, and whatever else the customer has published there."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    dns.records = [
        "v=spf1 include:_spf.google.com ~all",
        "some-vendor=abc123",
        _token("acct1", "customer.com"),
    ]
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    assert r.json()["verified"] is True
    assert dns.calls == ["customer.com"]


@pytest.mark.parametrize(
    "records,error,code",
    [
        pytest.param(["not-it", "nor-this"], None, "record_not_found", id="record-missing"),
        pytest.param([], RuntimeError("SERVFAIL"), "dns_lookup_failed", id="dns-failed"),
    ],
)
def test_a_failed_verify_says_what_to_publish_and_changes_nothing(
    db, as_caller, dns, records, error, code
):
    """Both failures hand the operator the record name and value, so the error
    is enough to act on without a second round trip to the listing."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    seeded = _seed_claim(db, "acct1", "customer.com")
    dns.records, dns.error = records, error
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert detail["error"] == code
    assert detail["record_name"] == "opteryx-domain-verification.customer.com"
    assert detail["record_value"] == _token("acct1", "customer.com")
    if code == "record_not_found":
        assert detail["records_found"] == 2
    assert _stored_claim(db, "acct1", "customer.com") == seeded


def test_verify_normalises_the_domain_in_the_path(db, as_caller, dns):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    dns.records = [_token("acct1", "customer.com")]
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/Customer.COM./verify")
    assert r.status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["verified"] is True


def test_verify_refuses_a_domain_since_added_to_the_blocklist(db, as_caller, dns, monkeypatch):
    """Intended, per domain-locking.md §8.3: a claim made before its domain was
    recognised as a public provider must not be able to verify afterwards."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    dns.records = [_token("acct1", "customer.com")]
    monkeypatch.setattr(
        domain_claims,
        "PUBLIC_EMAIL_DOMAINS",
        domain_claims.PUBLIC_EMAIL_DOMAINS | {"customer.com"},
    )
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 400
    assert "public email provider" in r.json()["detail"]
    assert dns.calls == []


@pytest.mark.parametrize("route", ["claim", "verify"])
def test_an_unreadable_holder_lookup_refuses_rather_than_allows(
    db, as_caller, dns, monkeypatch, route
):
    """`_find_verified_holder` is the only thing stopping two accounts from both
    verifying one domain. If it cannot answer, the answer is not "nobody"."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    if route == "verify":
        _seed_claim(db, "acct1", "customer.com")
    dns.records = [_token("acct1", "customer.com")]
    before = copy.deepcopy(db._store)

    def _unavailable(name):
        raise RuntimeError("deadline exceeded")

    monkeypatch.setattr(db, "collection_group", _unavailable)
    as_caller("alice")

    if route == "claim":
        r = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    else:
        r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 504
    assert db._store == before
    assert dns.calls == []


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------


def test_releasing_a_pending_claim_deletes_it(db, as_caller):
    """It never enforced anything, so there is no history worth keeping (§6.4)."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert r.status_code == 200
    assert r.json() == {"domain": "customer.com", "released": True, "revoked": False}
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_releasing_a_verified_domain_frees_it_for_another_account(db, as_caller):
    _seed_account(db, "acct1")
    _seed_account(db, "acct2")
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct2", "bob")
    _seed_claim(db, "acct1", "customer.com", verified=True)

    as_caller("bob")
    assert (
        client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"}).status_code
        == 409
    )

    as_caller("alice")
    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200

    as_caller("bob")
    assert (
        client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"}).status_code
        == 201
    )


def test_releasing_an_unclaimed_domain_is_404(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert r.status_code == 404
    assert r.json()["detail"] == "domain not found"


def test_release_leaves_every_member_where_they_are(db, as_caller):
    """Releasing a domain stops it routing new sign-ups; it does not touch the
    people already in the account. domain-locking.md's revoke (§6.4) depends on
    exactly this, so it is pinned before that work changes this route."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct1", "dave", role="member")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    members_before = {p: d for p, d in db._store.items() if "/members/" in p}
    as_caller("alice")

    client.delete("/v1/accounts/acct1/domains/customer.com")
    assert {p: d for p, d in db._store.items() if "/members/" in p} == members_before


def test_release_normalises_the_domain_in_the_path(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/CUSTOMER.com.").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_a_domain_added_to_the_blocklist_after_it_was_claimed_can_still_be_released(
    db, as_caller, monkeypatch
):
    """domain-locking.md §8.3. Releasing only ever reduces what an account
    holds, so the blocklist protects nothing here; applying it stranded the
    claim with no way out through the API. DOM-1 pinned this as a strict xfail;
    DOM-3 fixed it."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    monkeypatch.setattr(
        domain_claims,
        "PUBLIC_EMAIL_DOMAINS",
        domain_claims.PUBLIC_EMAIL_DOMAINS | {"customer.com"},
    )
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "revoked"


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def test_claim_verify_and_release_each_audit_once(db, as_caller, dns, audit_events):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    dns.records = [_token("acct1", "customer.com")]
    as_caller("alice")

    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    client.post("/v1/accounts/acct1/domains/customer.com/verify")
    client.delete("/v1/accounts/acct1/domains/customer.com")

    assert [e["event"] for e in audit_events] == [
        "domain.claimed",
        "domain.verified",
        "domain.revoked",
    ]
    for event in audit_events:
        assert event["actor"] == "alice"
        assert event["account_id"] == "acct1"
        assert event["domain"] == "customer.com"
        assert isinstance(event["timestamp"], int)


def test_repeats_and_refusals_audit_nothing(db, as_caller, dns, audit_events):
    """An audit event means something changed. A re-claim, a repeat verify, a
    failed verify and a refused caller change nothing, so they say nothing -
    otherwise the trail stops distinguishing actions from attempts."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct1", "bob", role="member")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    _seed_claim(db, "acct1", "example.org")
    dns.records = ["not-it"]

    as_caller("alice")
    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})  # re-claim
    client.post("/v1/accounts/acct1/domains/customer.com/verify")  # already verified
    client.post("/v1/accounts/acct1/domains/example.org/verify")  # record missing

    as_caller("bob")
    client.delete("/v1/accounts/acct1/domains/customer.com")  # forbidden

    assert audit_events == []


# ---------------------------------------------------------------------------
# DOM-3: the claim document (domain-locking.md §3.1)
# ---------------------------------------------------------------------------


def _seed_policy_claim(db, account_id, domain, status_="verified", **fields):
    """A claim in the DOM-3 shape, at `status_`, with `fields` over the defaults."""
    doc = {
        "domain": domain,
        "status": status_,
        "verified": status_ in ("verified", "at_risk"),
        "verified_at": 1_700_000_000 if status_ != "pending" else None,
        "claimed_at": 1_699_000_000,
        "claimed_by": "someone",
        **domains_routes.claim_defaults(),
        **fields,
    }
    db.seed(f"billing_accounts/{account_id}/domains/{domain}", doc)
    return doc


POLICY_FIELDS = {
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


def test_a_new_claim_is_stored_pending_with_every_policy_default(db, as_caller):
    """Spelled out rather than compared with `claim_defaults()`, so a default
    that changes - `auto_join` turning on, above all - fails here on purpose."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    stored = _stored_claim(db, "acct1", "customer.com")
    assert stored["status"] == "pending"
    assert stored["verified"] is False
    assert {k: stored[k] for k in POLICY_FIELDS} == POLICY_FIELDS


def test_verify_writes_status_and_the_boolean_together(db, as_caller, dns):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")
    client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    dns.records = [_token("acct1", "customer.com")]

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    stored = _stored_claim(db, "acct1", "customer.com")
    assert stored["status"] == "verified"
    assert stored["verified"] is True
    assert stored["last_checked_at"] == stored["verified_at"] is not None
    assert stored["check_failures"] == 0
    assert r.json()["status"] == "verified"


@pytest.mark.parametrize("verified,expected", [(True, "verified"), (False, "pending")])
def test_a_claim_from_before_dom3_answers_in_the_new_shape(db, as_caller, verified, expected):
    """Until the backfill has run, old claims have neither `status` nor policy
    fields. They are shown at their defaults, with `status` derived from
    `verified` - and nothing is written just because someone looked."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=verified)
    before = copy.deepcopy(db._store)
    as_caller("alice")

    listed = client.get("/v1/accounts/acct1/domains").json()["domains"][0]
    reclaimed = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    for body in (listed, reclaimed):
        assert body["status"] == expected
        assert {k: body[k] for k in POLICY_FIELDS} == POLICY_FIELDS
    assert db._store == before


@pytest.mark.parametrize(
    "data,expected",
    [
        pytest.param({"status": "at_risk", "verified": True}, "at_risk", id="status-wins"),
        pytest.param({"status": "revoked", "verified": True}, "revoked", id="revoked"),
        pytest.param({"status": "bogus", "verified": True}, "verified", id="unknown-falls-back"),
        pytest.param({}, "pending", id="nothing"),
    ],
)
def test_claim_status(data, expected):
    assert domains_routes.claim_status(data) == expected


def test_claim_defaults_are_never_shared_between_claims():
    first = domains_routes.claim_defaults()
    first["guest_allowlist"].append("x@customer.com")
    first["default_workspaces"].append("analytics")
    assert domains_routes.claim_defaults()["guest_allowlist"] == []
    assert domains_routes.claim_defaults()["default_workspaces"] == []


# ---------------------------------------------------------------------------
# DOM-3: the blocklist in config, over an in-code floor (§8.3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "configured",
    [
        pytest.param("customer.com", id="one"),
        pytest.param("fastmail.com, Customer.COM. ,", id="list-normalised"),
    ],
)
def test_config_adds_to_the_blocklist(db, as_caller, monkeypatch, configured):
    monkeypatch.setenv("PUBLIC_EMAIL_DOMAINS", configured)
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"})
    assert r.status_code == 400
    assert "public email provider" in r.json()["detail"]
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_config_can_be_a_list(monkeypatch):
    """The config document can hold a list as well as a string."""
    real = domain_claims.get_config
    monkeypatch.setattr(
        domain_claims,
        "get_config",
        lambda key, default=None: (
            ["customer.com", 42, "not a domain"]
            if key == "PUBLIC_EMAIL_DOMAINS"
            else real(key, default)
        ),
    )
    blocked = domains_routes.public_email_domains()
    assert "customer.com" in blocked
    assert "not a domain" not in blocked


@pytest.mark.parametrize(
    "configured",
    [
        pytest.param("", id="empty"),
        pytest.param(" , ,", id="only-commas"),
        pytest.param("not a domain, ://", id="garbage"),
        pytest.param("customer.com", id="unrelated-entry"),
    ],
)
def test_config_can_never_remove_the_floor(db, as_caller, monkeypatch, configured):
    """An empty, malformed or unrelated config value must not clear the
    blocklist: every in-code provider is still refused."""
    monkeypatch.setenv("PUBLIC_EMAIL_DOMAINS", configured)
    assert domains_routes.PUBLIC_EMAIL_DOMAINS <= domains_routes.public_email_domains()

    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")
    assert (
        client.post("/v1/accounts/acct1/domains", json={"domain": "gmail.com"}).status_code == 400
    )


def test_a_domain_blocklisted_by_config_cannot_verify_but_can_be_released(
    db, as_caller, dns, monkeypatch
):
    """§8.3 again, now that a config change - not a deploy - is what grows the
    list: verifying is acquiring and is refused; releasing is not and works."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    dns.records = [_token("acct1", "customer.com")]
    monkeypatch.setenv("PUBLIC_EMAIL_DOMAINS", "customer.com")
    as_caller("alice")

    assert client.post("/v1/accounts/acct1/domains/customer.com/verify").status_code == 400
    assert dns.calls == []
    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_release_still_refuses_a_malformed_domain(db, as_caller):
    """Taking the blocklist off release is not taking validation off it."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")
    assert client.delete("/v1/accounts/acct1/domains/not_a_domain").status_code == 400


# ---------------------------------------------------------------------------
# DOM-3: PATCH .../domains/{domain} (§10)
# ---------------------------------------------------------------------------


def _patch(body, domain="customer.com", account="acct1"):
    return client.patch(f"/v1/accounts/{account}/domains/{domain}", json=body)


@pytest.fixture
def admin(db, as_caller):
    """acct1 with billing_admin alice signed in."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_caller("alice")


def test_patch_sets_every_policy_field(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    body = {
        "auto_join": True,
        "default_role": "member",
        "allow_subdomains": True,
        "default_workspaces": ["analytics", "finance_reports"],
        "guest_allowlist": ["contractor@customer.com"],
        "contact_hint": "it-help@customer.com",
    }

    r = _patch(body)
    assert r.status_code == 200
    stored = _stored_claim(db, "acct1", "customer.com")
    for field, value in body.items():
        assert r.json()[field] == value
        assert stored[field] == value


def test_patch_changes_only_the_fields_sent(db, admin):
    _seed_policy_claim(
        db,
        "acct1",
        "customer.com",
        default_workspaces=["analytics"],
        contact_hint="it@customer.com",
    )
    before = copy.deepcopy(_stored_claim(db, "acct1", "customer.com"))

    assert _patch({"auto_join": True}).status_code == 200
    after = _stored_claim(db, "acct1", "customer.com")
    assert after == {**before, "auto_join": True}


@pytest.mark.parametrize(
    "status_,allowed",
    [
        pytest.param("verified", True, id="verified"),
        pytest.param("at_risk", True, id="at_risk-still-enforces"),
        pytest.param("pending", False, id="pending"),
        pytest.param("revoked", False, id="revoked"),
    ],
)
def test_only_a_claim_that_enforces_can_be_configured(db, admin, audit_events, status_, allowed):
    _seed_policy_claim(db, "acct1", "customer.com", status_=status_)
    before = copy.deepcopy(db._store)

    r = _patch({"auto_join": True})
    if allowed:
        assert r.status_code == 200
    else:
        assert r.status_code == 409
        assert r.json()["detail"]["error"] == "claim_not_verified"
        assert r.json()["detail"]["status"] == status_
        assert db._store == before
        assert audit_events == []


@pytest.mark.parametrize("verified,code", [(True, 200), (False, 409)])
def test_a_claim_from_before_dom3_is_judged_by_its_boolean(db, admin, verified, code):
    """A claim the backfill has not reached has no `status`. Its `verified`
    decides, and a successful PATCH writes only the fields it changes."""
    _seed_claim(db, "acct1", "customer.com", verified=verified)

    assert _patch({"auto_join": True}).status_code == code
    if verified:
        stored = _stored_claim(db, "acct1", "customer.com")
        assert stored["auto_join"] is True
        assert "status" not in stored  # the backfill's job, not this route's


def test_patching_an_unclaimed_domain_is_404(db, admin):
    r = _patch({"auto_join": True})
    assert r.status_code == 404
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_patching_another_accounts_claim_is_404(db, admin):
    """The claim is looked up under the account in the path, never by domain."""
    _seed_account(db, "acct2")
    _seed_policy_claim(db, "acct2", "customer.com")

    assert _patch({"auto_join": True}).status_code == 404
    assert _stored_claim(db, "acct2", "customer.com")["auto_join"] is False


def test_patch_normalises_the_domain_in_the_path(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    assert _patch({"auto_join": True}, domain="Customer.COM.").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["auto_join"] is True


def test_patch_refuses_a_domain_since_added_to_the_blocklist(db, admin, monkeypatch):
    """Configuring enforcement on a domain nobody may claim is acquiring more of
    it, not less. Release is the way out (§8.3)."""
    _seed_policy_claim(db, "acct1", "customer.com")
    monkeypatch.setenv("PUBLIC_EMAIL_DOMAINS", "customer.com")
    assert _patch({"auto_join": True}).status_code == 400
    assert _stored_claim(db, "acct1", "customer.com")["auto_join"] is False


@pytest.mark.parametrize("role", ["billing_admin", "service_account", "admin", "Member", ""])
def test_default_role_is_member_and_nothing_else(db, admin, role):
    """§3.1: anything wider is privilege escalation by sign-up."""
    _seed_policy_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)

    r = _patch({"default_role": role})
    assert r.status_code == 400
    assert r.json()["detail"]["field"] == "default_role"
    assert db._store == before


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"auto_join": "true"}, id="string-for-bool"),
        pytest.param({"auto_join": 1}, id="int-for-bool"),
        pytest.param({"autojoin": True}, id="misspelt-field"),
        pytest.param({"default_workspaces": "analytics"}, id="string-for-list"),
        pytest.param({"guest_allowlist": [1]}, id="int-in-list"),
    ],
)
def test_a_malformed_body_is_refused_whole(db, admin, body):
    _seed_policy_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)
    assert _patch(body).status_code == 422
    assert db._store == before


@pytest.mark.parametrize(
    "field",
    ["auto_join", "default_role", "allow_subdomains", "default_workspaces", "guest_allowlist"],
)
def test_only_contact_hint_can_be_set_to_null(db, admin, field):
    _seed_policy_claim(db, "acct1", "customer.com")
    r = _patch({field: None})
    assert r.status_code == 400
    assert r.json()["detail"]["field"] == field


@pytest.mark.parametrize("cleared", [None, "", "   "])
def test_contact_hint_can_be_cleared(db, admin, cleared):
    _seed_policy_claim(db, "acct1", "customer.com", contact_hint="it@customer.com")
    assert _patch({"contact_hint": cleared}).status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["contact_hint"] is None


def test_contact_hint_may_be_outside_the_domain(db, admin):
    """It is wherever the organisation's help desk is - often a vendor."""
    _seed_policy_claim(db, "acct1", "customer.com")
    assert _patch({"contact_hint": " help@vendor.example "}).status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["contact_hint"] == "help@vendor.example"


@pytest.mark.parametrize("hint", ["not an address", "a@b@c", "@customer.com", "it@", "a b@c.com"])
def test_contact_hint_must_be_an_address(db, admin, hint):
    _seed_policy_claim(db, "acct1", "customer.com")
    r = _patch({"contact_hint": hint})
    assert r.status_code == 400
    assert r.json()["detail"]["field"] == "contact_hint"


@pytest.mark.parametrize("name", ["Analytics", "my-workspace", "a.b", "../etc", "", "9lives"])
def test_default_workspaces_must_be_names_a_workspace_could_have(db, admin, name):
    """The rule workspace creation applies, so DOM-8 never grants on a name that
    could not exist - or, worse, one that reaches outside a workspace."""
    _seed_policy_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)
    r = _patch({"default_workspaces": ["analytics", name]})
    assert r.status_code == 400
    assert r.json()["detail"]["field"] == "default_workspaces"
    assert db._store == before


def test_default_workspaces_are_deduplicated_in_order(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    _patch({"default_workspaces": ["finance", "analytics", "finance"]})
    assert _stored_claim(db, "acct1", "customer.com")["default_workspaces"] == [
        "finance",
        "analytics",
    ]


def test_default_workspaces_are_bounded(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    limit = domains_routes.MAX_DEFAULT_WORKSPACES
    assert _patch({"default_workspaces": [f"w{i}" for i in range(limit)]}).status_code == 200
    assert _patch({"default_workspaces": [f"w{i}" for i in range(limit + 1)]}).status_code == 400


def test_guest_addresses_are_normalised_and_deduplicated(db, admin):
    """Case and plus-addressing are not distinct people (§8.1) - and a list that
    treated them as such would be a lock bypassed by one `+`."""
    _seed_policy_claim(db, "acct1", "customer.com")
    _patch(
        {
            "guest_allowlist": [
                " Contractor@Customer.com ",
                "contractor+ci@customer.com",
                "auditor@eu.customer.com",
            ]
        }
    )
    assert _stored_claim(db, "acct1", "customer.com")["guest_allowlist"] == [
        "contractor@customer.com",
        "auditor@eu.customer.com",
    ]


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("someone@gmail.com", id="other-domain"),
        pytest.param("someone@evilcustomer.com", id="suffix-lookalike"),
        pytest.param("someone@customer.com.evil.net", id="prefix-lookalike"),
        pytest.param("customer.com", id="no-at"),
        pytest.param("+x@customer.com", id="empty-after-plus"),
        pytest.param("a@b@customer.com", id="two-ats"),
    ],
)
def test_guest_addresses_must_be_in_the_claimed_domain(db, admin, address):
    """An address outside the domain is never locked by this claim, so
    exempting it is a mistake - and a lookalike passing would be a worse one."""
    _seed_policy_claim(db, "acct1", "customer.com")
    r = _patch({"guest_allowlist": ["ok@customer.com", address]})
    assert r.status_code == 400
    assert r.json()["detail"]["field"] == "guest_allowlist"
    assert _stored_claim(db, "acct1", "customer.com")["guest_allowlist"] == []


def test_guest_allowlist_is_bounded(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    limit = domains_routes.MAX_GUEST_ALLOWLIST
    many = [f"g{i}@customer.com" for i in range(limit + 1)]
    assert _patch({"guest_allowlist": many[:limit]}).status_code == 200
    assert _patch({"guest_allowlist": many}).status_code == 400


def test_one_bad_field_refuses_the_whole_patch(db, admin):
    _seed_policy_claim(db, "acct1", "customer.com")
    before = copy.deepcopy(db._store)
    assert _patch({"auto_join": True, "default_role": "billing_admin"}).status_code == 400
    assert db._store == before


def test_policy_change_is_audited_with_before_and_after(db, admin, audit_events):
    _seed_policy_claim(db, "acct1", "customer.com", default_workspaces=["analytics"])

    _patch({"auto_join": True, "default_role": "member", "default_workspaces": ["finance"]})
    assert len(audit_events) == 1
    event = audit_events[0]
    assert event["event"] == "domain.policy_changed"
    assert event["actor"] == "alice"
    assert event["account_id"] == "acct1"
    assert event["domain"] == "customer.com"
    assert isinstance(event["timestamp"], int)
    # Only what changed: default_role was sent but was already "member".
    assert event["before"] == {"auto_join": False, "default_workspaces": ["analytics"]}
    assert event["after"] == {"auto_join": True, "default_workspaces": ["finance"]}


def test_a_patch_that_changes_nothing_writes_nothing(db, admin, audit_events):
    _seed_policy_claim(db, "acct1", "customer.com", auto_join=True)
    path = "billing_accounts/acct1/domains/customer.com"
    version = db._store.version(path)

    r = _patch({"auto_join": True, "contact_hint": None})
    assert r.status_code == 200
    assert db._store.version(path) == version
    assert audit_events == []
    assert _patch({}).status_code == 200
    assert db._store.version(path) == version


def test_a_claim_released_mid_patch_is_404_not_500(db, admin, audit_events, monkeypatch):
    """Released between the PATCH's read and its write: the update finds no
    document. That is the claim not existing, and nothing is audited."""
    _seed_policy_claim(db, "acct1", "customer.com")
    path = "billing_accounts/acct1/domains/customer.com"
    real_get = domains_routes._domains_collection

    def _released_after_read(db_, account_id):
        coll = real_get(db_, account_id)
        ref = coll.document("customer.com")
        snap = ref.get()

        class _Ref:
            def get(self, *a, **k):
                del db._store[path]
                return snap

            def update(self, *a, **k):
                return ref.update(*a, **k)

        class _Coll:
            def document(self, _):
                return _Ref()

        return _Coll()

    monkeypatch.setattr(domains_routes, "_domains_collection", _released_after_read)
    r = _patch({"auto_join": True})
    assert r.status_code == 404
    assert path not in db._store
    assert audit_events == []


# ---------------------------------------------------------------------------
# DOM-4: the registry and the transactional verify (§3.2, §4, §11.6)
# ---------------------------------------------------------------------------

REGISTRY = "verified_domains/customer.com"


def _two_claimants(db, verified_first=False):
    """acct1 (alice) and acct2 (bob) both claiming customer.com."""
    for account, admin_ in (("acct1", "alice"), ("acct2", "bob")):
        _seed_account(db, account)
        _seed_member(db, account, admin_)
    _seed_policy_claim(
        db, "acct1", "customer.com", status_="verified" if verified_first else "pending"
    )
    _seed_policy_claim(db, "acct2", "customer.com", status_="pending")


def _verify_as(as_caller, identity, account):
    as_caller(identity)
    return client.post(f"/v1/accounts/{account}/domains/customer.com/verify")


def test_verify_takes_the_registry_document(db, as_caller, dns):
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]

    assert _verify_as(as_caller, "alice", "acct1").status_code == 200
    claim = _stored_claim(db, "acct1", "customer.com")
    assert db._store[REGISTRY] == {
        "account_id": "acct1",
        "domain": "customer.com",
        "verified_at": claim["verified_at"],
    }


def test_a_second_account_is_refused_once_the_first_has_verified(db, as_caller, dns):
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com"), _token("acct2", "customer.com")]
    assert _verify_as(as_caller, "alice", "acct1").status_code == 200
    dns.calls.clear()

    r = _verify_as(as_caller, "bob", "acct2")
    assert r.status_code == 409
    assert dns.calls == []
    assert db._store[REGISTRY]["account_id"] == "acct1"
    assert _stored_claim(db, "acct2", "customer.com")["status"] == "pending"


@pytest.mark.parametrize("route", ["claim", "verify"])
def test_the_registry_alone_is_enough_to_refuse(db, as_caller, dns, route):
    """A registry document with no verified claim the old query could find - the
    registry is consulted, not just the query."""
    _seed_account(db, "acct2")
    _seed_member(db, "acct2", "bob")
    if route == "verify":
        _seed_policy_claim(db, "acct2", "customer.com", status_="pending")
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 1})
    dns.records = [_token("acct2", "customer.com")]
    as_caller("bob")

    if route == "claim":
        r = client.post("/v1/accounts/acct2/domains", json={"domain": "customer.com"})
    else:
        r = client.post("/v1/accounts/acct2/domains/customer.com/verify")
    assert r.status_code == 409
    assert dns.calls == []


def test_an_unreadable_registry_refuses_rather_than_allows(db, as_caller, dns, monkeypatch):
    _two_claimants(db)
    dns.records = [_token("acct2", "customer.com")]
    real_collection = db.collection

    def _registry_down(name):
        if name == "verified_domains":
            raise RuntimeError("deadline exceeded")
        return real_collection(name)

    monkeypatch.setattr(db, "collection", _registry_down)
    assert _verify_as(as_caller, "bob", "acct2").status_code == 504
    assert dns.calls == []


def test_a_verification_that_lands_mid_flight_wins_and_the_other_is_refused(
    db, as_caller, dns, audit_events
):
    """§4's race through the real route. acct1 passes the early check and DNS;
    acct2's whole verification commits between acct1's transaction reading the
    registry (empty) and committing. acct1's commit aborts, the decorator re-runs
    it, it sees acct2, and it is refused. Exactly one holder."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]
    acct2_updates = {
        "status": "verified",
        "verified": True,
        "verified_at": 1_800_000_000,
        "last_checked_at": 1_800_000_000,
        "check_failures": 0,
    }
    db.interleave(
        lambda: domains_routes._commit_verification(
            db.transaction(), db, "acct2", "customer.com", acct2_updates
        )
    )

    r = _verify_as(as_caller, "alice", "acct1")
    assert r.status_code == 409
    assert db._store[REGISTRY]["account_id"] == "acct2"
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "pending"
    assert _stored_claim(db, "acct1", "customer.com")["verified"] is False
    assert _stored_claim(db, "acct2", "customer.com")["status"] == "verified"
    # acct1's first attempt, acct2's, acct1's retry.
    assert db.transaction_attempts == 3
    assert audit_events == []


def test_a_claim_released_mid_verification_leaves_no_registry_document(db, as_caller, dns):
    """Registry and claim land together or not at all (§11.6)."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]
    db.interleave(lambda: db._store.pop("billing_accounts/acct1/domains/customer.com"))

    r = _verify_as(as_caller, "alice", "acct1")
    assert r.status_code == 404
    assert REGISTRY not in db._store
    assert _stored_claim(db, "acct1", "customer.com") is None


def test_a_double_click_verifies_and_audits_once(db, as_caller, dns, audit_events):
    """The same account's own verification lands mid-flight. The retry finds the
    claim already verified and its own registry document: nothing more to write,
    nothing more to audit."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]
    first = {
        "status": "verified",
        "verified": True,
        "verified_at": 1_800_000_000,
        "last_checked_at": 1_800_000_000,
        "check_failures": 0,
    }
    db.interleave(
        lambda: domains_routes._commit_verification(
            db.transaction(), db, "acct1", "customer.com", first
        )
    )

    r = _verify_as(as_caller, "alice", "acct1")
    assert r.status_code == 200
    assert r.json()["verified_at"] == 1_800_000_000
    assert _stored_claim(db, "acct1", "customer.com")["verified_at"] == 1_800_000_000
    assert audit_events == []


def test_a_registry_document_already_ours_is_kept_and_the_claim_verified(db, as_caller, dns):
    """E.g. a claim the backfill registered but whose status was then reset by
    hand. Verify completes the claim and does not try to create the document
    again (which would fail the commit)."""
    _two_claimants(db)
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 1})
    dns.records = [_token("acct1", "customer.com")]

    assert _verify_as(as_caller, "alice", "acct1").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "verified"
    assert db._store[REGISTRY]["verified_at"] == 1


@pytest.mark.parametrize("holder,code", [("acct2", 409), ("acct1", 503), (None, 503)])
def test_a_registry_document_created_under_a_stale_read_is_handled(
    db, as_caller, dns, monkeypatch, holder, code
):
    """`create` refusing at commit: whoever made the document holds the domain.
    Somebody else is the ordinary 409; us, or nobody by now, is a retry."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]
    if holder:
        db.seed(REGISTRY, {"account_id": holder, "domain": "customer.com", "verified_at": 1})
    real_holder = domains_routes._current_holder
    calls = []

    def _first_says_nobody(db_, domain):
        calls.append(domain)
        return None if len(calls) == 1 else real_holder(db_, domain)

    def _already_exists(*a, **k):
        raise domains_routes.AlreadyExists("verified_domains/customer.com")

    monkeypatch.setattr(domains_routes, "_current_holder", _first_says_nobody)
    monkeypatch.setattr(domains_routes, "_commit_verification", _already_exists)
    assert _verify_as(as_caller, "alice", "acct1").status_code == code


def test_contention_that_outlasts_the_retries_is_a_503(db, as_caller, dns, monkeypatch):
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]

    def _exhausted(*a, **k):
        try:
            raise domains_routes.Aborted("contention")
        except domains_routes.Aborted as exc:
            raise ValueError("Failed to commit transaction in 5 attempts.") from exc

    monkeypatch.setattr(domains_routes, "_commit_verification", _exhausted)
    r = _verify_as(as_caller, "alice", "acct1")
    assert r.status_code == 503
    assert r.json()["detail"]["error"] == "contended"


def test_any_other_value_error_is_not_passed_off_as_contention(db, as_caller, dns, monkeypatch):
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]

    def _bug(*a, **k):
        raise ValueError("a programming error")

    monkeypatch.setattr(domains_routes, "_commit_verification", _bug)
    as_caller("alice")
    with pytest.raises(ValueError, match="a programming error"):
        client.post("/v1/accounts/acct1/domains/customer.com/verify")


def test_releasing_a_verified_domain_deletes_its_registry_document(db, as_caller, dns):
    """Otherwise a released domain stays locked to an account that no longer
    claims it - and nobody else could ever verify it."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com"), _token("acct2", "customer.com")]
    assert _verify_as(as_caller, "alice", "acct1").status_code == 200

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert REGISTRY not in db._store
    assert _verify_as(as_caller, "bob", "acct2").status_code == 200
    assert db._store[REGISTRY]["account_id"] == "acct2"


def test_releasing_a_pending_claim_never_frees_another_accounts_domain(db, as_caller):
    _two_claimants(db, verified_first=True)
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 1})
    as_caller("bob")

    assert client.delete("/v1/accounts/acct2/domains/customer.com").status_code == 200
    assert _stored_claim(db, "acct2", "customer.com") is None
    assert db._store[REGISTRY]["account_id"] == "acct1"


def test_a_claim_released_concurrently_is_404_and_frees_nothing_of_anyone_elses(db, as_caller):
    """acct2's pending claim disappears mid-release. The retry finds nothing of
    acct2's to delete; acct1's registry document is untouched."""
    _two_claimants(db, verified_first=True)
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 1})
    db.interleave(lambda: db._store.pop("billing_accounts/acct2/domains/customer.com"))
    as_caller("bob")

    r = client.delete("/v1/accounts/acct2/domains/customer.com")
    assert r.status_code == 404
    assert db._store[REGISTRY]["account_id"] == "acct1"


def test_an_orphaned_registry_document_of_our_own_can_be_released(db, as_caller):
    """The claim is gone but the registry still names this account: a lock with
    no claim behind it. Release clears it rather than answering 404 forever."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    db.seed(REGISTRY, {"account_id": "acct1", "domain": "customer.com", "verified_at": 1})
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert REGISTRY not in db._store


def test_release_contention_that_outlasts_the_retries_is_a_503(db, as_caller, monkeypatch):
    _two_claimants(db, verified_first=True)

    def _exhausted(*a, **k):
        try:
            raise domains_routes.Aborted("contention")
        except domains_routes.Aborted as exc:
            raise ValueError("Failed to commit transaction in 5 attempts.") from exc

    monkeypatch.setattr(domains_routes, "_commit_release", _exhausted)
    as_caller("alice")
    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 503
    assert _stored_claim(db, "acct1", "customer.com") is not None


def test_a_stale_read_still_cannot_overwrite_another_holder(db, as_caller, dns):
    """§4's belt and braces. acct2's registry document appears after acct1's
    transaction read the registry as empty, in a way the read-tracking does
    not see (`dict.__setitem__` skips the double's version counter: the
    stand-in for a read Firestore failed to protect). Only `create` stands
    between acct1 and overwriting acct2 - and it refuses, so acct1 is refused."""
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com")]
    db.interleave(
        lambda: dict.__setitem__(
            db._store, REGISTRY, {"account_id": "acct2", "domain": "customer.com", "verified_at": 1}
        )
    )

    r = _verify_as(as_caller, "alice", "acct1")
    assert r.status_code == 409
    assert db._store[REGISTRY]["account_id"] == "acct2"
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "pending"


# ---------------------------------------------------------------------------
# Revoke (§6.4, §10): DELETE keeps a claim that enforced
# ---------------------------------------------------------------------------

REVOKE_AT = 1_800_000_000


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr(domains_routes.time, "time", lambda: REVOKE_AT)


def _held(db, status_="verified", account="acct1", **extra):
    """acct1 (alice) holding customer.com in `status_`, registered."""
    _seed_account(db, account)
    _seed_member(db, account, "alice")
    db.seed(
        f"billing_accounts/{account}/domains/customer.com",
        {
            "domain": "customer.com",
            "status": status_,
            "verified": status_ in ("verified", "at_risk"),
            "verified_at": 1_700_000_000,
            "claimed_at": 1_699_000_000,
            "claimed_by": "someone",
            **domain_claims.claim_defaults(),
            **extra,
        },
    )
    db.seed(REGISTRY, {"account_id": account, "domain": "customer.com", "verified_at": 1})


@pytest.mark.parametrize("status_", ["verified", "at_risk"])
def test_releasing_an_enforcing_claim_revokes_it_and_keeps_the_document(
    db, as_caller, frozen, audit_events, status_
):
    _held(
        db, status_, auto_join=True, at_risk_since=REVOKE_AT - 5 if status_ == "at_risk" else None
    )
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert r.status_code == 200
    assert r.json() == {"domain": "customer.com", "released": True, "revoked": True}

    claim = _stored_claim(db, "acct1", "customer.com")
    assert claim["status"] == "revoked"
    # The legacy collection-group query still reads the boolean.
    assert claim["verified"] is False
    assert claim["revoked_at"] == REVOKE_AT
    assert claim["revoked_by"] == "alice"
    # History, not a reset: when it was verified and how it was configured stay.
    assert claim["verified_at"] == 1_700_000_000
    assert claim["auto_join"] is True
    assert REGISTRY not in db._store
    assert [e["event"] for e in audit_events] == ["domain.revoked"]
    assert audit_events[0]["actor"] == "alice"
    assert audit_events[0]["timestamp"] == REVOKE_AT


def test_a_revoked_claim_shows_as_revoked(db, as_caller):
    _held(db)
    as_caller("alice")
    client.delete("/v1/accounts/acct1/domains/customer.com")

    [claim] = client.get("/v1/accounts/acct1/domains").json()["domains"]
    assert claim["status"] == "revoked"
    assert claim["verified"] is False


def test_removing_a_lapsed_claim_clears_it_from_the_list(db, as_caller, audit_events):
    """A second DELETE - Remove on a Lapsed domain - takes it out of the list.
    The `domain.revoked` event from the first is the lasting record."""
    _held(db)
    as_caller("alice")
    client.delete("/v1/accounts/acct1/domains/customer.com")
    assert [e["event"] for e in audit_events] == ["domain.revoked"]
    audit_events.clear()

    # A plain DELETE again is a no-op: it may have raced the re-check.
    kept = dict(_stored_claim(db, "acct1", "customer.com"))
    again = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert again.json() == {"domain": "customer.com", "released": True, "revoked": True}
    assert _stored_claim(db, "acct1", "customer.com") == kept
    assert audit_events == []

    r = client.delete("/v1/accounts/acct1/domains/customer.com?clear=true")
    assert r.status_code == 200
    assert r.json() == {"domain": "customer.com", "released": True, "revoked": False}
    assert client.get("/v1/accounts/acct1/domains").json()["domains"] == []
    assert [e["event"] for e in audit_events] == ["domain.cleared"]
    # Gone, so a third is a 404 like any domain the account never had.
    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 404


def test_clear_never_removes_a_claim_that_still_locks(db, as_caller):
    """`clear` on a verified claim revokes it, as a plain DELETE does."""
    _held(db)
    as_caller("alice")
    r = client.delete("/v1/accounts/acct1/domains/customer.com?clear=true")
    assert r.json()["revoked"] is True
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "revoked"


def test_a_cleared_domain_added_again_starts_with_a_fresh_policy(db, as_caller):
    """Clearing forgets the old policy: auto-join must not come back on its own."""
    _held(db, "revoked", revoked_at=1, revoked_by="someone", auto_join=True)
    as_caller("alice")
    client.delete("/v1/accounts/acct1/domains/customer.com?clear=true")

    added = client.post("/v1/accounts/acct1/domains", json={"domain": "customer.com"}).json()
    assert added["status"] == "pending"
    assert added.get("auto_join") is not True


def test_a_revoked_claim_with_our_registry_entry_left_behind_is_cleared(db, as_caller):
    """Divergent data: revoked, yet still registered to us. A lock with no
    claim enforcing it, so release takes it out - without touching the claim."""
    _held(db, "revoked", revoked_at=1, revoked_by="someone")
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert REGISTRY not in db._store
    assert _stored_claim(db, "acct1", "customer.com")["revoked_by"] == "someone"


def test_revoking_never_frees_another_accounts_registry_entry(db, as_caller):
    """acct1's claim says verified, but the registry names acct2 - divergent.
    Revoking acct1's claim must leave acct2's lock alone."""
    _held(db)
    db.seed(REGISTRY, {"account_id": "acct2", "domain": "customer.com", "verified_at": 1})
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com")["status"] == "revoked"
    assert db._store[REGISTRY]["account_id"] == "acct2"


def test_a_revoked_domain_is_free_for_another_account(db, as_caller, dns):
    _two_claimants(db)
    dns.records = [_token("acct1", "customer.com"), _token("acct2", "customer.com")]
    assert _verify_as(as_caller, "alice", "acct1").status_code == 200
    assert client.delete("/v1/accounts/acct1/domains/customer.com").json()["revoked"] is True

    assert _verify_as(as_caller, "bob", "acct2").status_code == 200
    assert db._store[REGISTRY]["account_id"] == "acct2"
    # And the old holder cannot now take it back.
    assert _verify_as(as_caller, "alice", "acct1").status_code == 409


def test_the_same_account_can_verify_a_revoked_claim_again(db, as_caller, dns):
    """§6.4: claimable again, including by the same account. Verify works on the
    revoked document directly and clears the revocation."""
    _held(db)
    dns.records = [_token("acct1", "customer.com")]
    as_caller("alice")
    client.delete("/v1/accounts/acct1/domains/customer.com")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    claim = _stored_claim(db, "acct1", "customer.com")
    assert claim["status"] == "verified"
    assert claim["verified"] is True
    assert claim["revoked_at"] is None and claim["revoked_by"] is None
    assert db._store[REGISTRY]["account_id"] == "acct1"


def test_a_claim_revoked_concurrently_is_left_revoked(db, as_caller, audit_events):
    """The re-verification job revokes the claim between our read and commit.
    The retry sees `revoked` and leaves the job's record - and its actor -
    alone."""
    _held(db, "at_risk")

    def _job_revokes():
        path = "billing_accounts/acct1/domains/customer.com"
        db._store[path] = {
            **db._store[path],
            "status": "revoked",
            "verified": False,
            "revoked_at": 5,
            "revoked_by": "system:domain-reverification",
        }
        db._store.pop(REGISTRY)

    db.interleave(_job_revokes)
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert r.status_code == 200
    assert r.json()["revoked"] is True
    assert db.transaction_attempts == 2  # the first commit lost, the retry re-read
    assert (
        _stored_claim(db, "acct1", "customer.com")["revoked_by"] == "system:domain-reverification"
    )
    assert audit_events == []


# ---------------------------------------------------------------------------
# An at-risk claim, checked by hand (DOM-12: the banner and its button)
# ---------------------------------------------------------------------------


def _at_risk(db, since=1_700_100_000, **fields):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_policy_claim(
        db,
        "acct1",
        "customer.com",
        status_="at_risk",
        at_risk_since=since,
        at_risk_notices=["detected"],
        check_failures=0,
        auto_join=True,
        **fields,
    )
    db.seed("verified_domains/customer.com", {"account_id": "acct1", "domain": "customer.com"})


def test_checking_an_at_risk_claim_whose_record_is_back_recovers_it(
    db, as_caller, dns, audit_events
):
    _at_risk(db)
    dns.records = [domains_routes._verification_token("acct1", "customer.com")]
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    assert r.json()["status"] == "verified"
    assert r.json()["grace_ends_at"] is None
    stored = _stored_claim(db, "acct1", "customer.com")
    assert stored["status"] == "verified"
    assert stored["at_risk_since"] is None
    assert stored["at_risk_notices"] == []
    assert stored["verified_at"] == 1_700_000_000  # the date it was proven, kept
    assert stored["auto_join"] is True  # policy survives the episode
    assert db._store["verified_domains/customer.com"]["account_id"] == "acct1"
    [event] = audit_events
    assert (event["event"], event["actor"]) == ("domain.recovered", "alice")


def test_checking_an_at_risk_claim_whose_record_is_still_missing_changes_nothing(
    db, as_caller, dns, audit_events
):
    """Only a scheduled run moves a grace period on: a button press must not
    start, extend or end one."""
    _at_risk(db)
    dns.records = ["something-else"]
    as_caller("alice")
    before = dict(_stored_claim(db, "acct1", "customer.com"))

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "record_not_found"
    assert _stored_claim(db, "acct1", "customer.com") == before
    assert audit_events == []


def test_a_dns_failure_on_an_at_risk_check_changes_nothing(db, as_caller, dns):
    _at_risk(db)
    dns.error = RuntimeError("SERVFAIL")
    as_caller("alice")
    before = dict(_stored_claim(db, "acct1", "customer.com"))

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.json()["detail"]["error"] == "dns_lookup_failed"
    assert _stored_claim(db, "acct1", "customer.com") == before


def test_a_claim_that_left_at_risk_mid_check_is_not_overwritten(db, as_caller, dns, audit_events):
    """Revoked by the scheduler between the DNS answer and the write: the
    transaction sees it and leaves it revoked."""
    _at_risk(db)
    dns.records = [domains_routes._verification_token("acct1", "customer.com")]
    path = "billing_accounts/acct1/domains/customer.com"
    db.interleave(
        lambda: db._store.__setitem__(
            path, {**db._store[path], "status": "revoked", "verified": False}
        )
    )
    as_caller("alice")

    r = client.post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    assert r.json()["status"] == "revoked"
    assert audit_events == []


def test_an_at_risk_claim_says_when_its_grace_period_ends(db, as_caller, monkeypatch):
    monkeypatch.setenv("DOMAIN_REVERIFY_GRACE_DAYS", "14")
    _at_risk(db, since=1_700_100_000)
    as_caller("alice")

    [claim] = client.get("/v1/accounts/acct1/domains").json()["domains"]
    assert claim["grace_ends_at"] == 1_700_100_000 + 14 * 86400


def test_only_an_at_risk_claim_has_a_grace_period(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_policy_claim(db, "acct1", "customer.com", at_risk_since=1_700_100_000)
    as_caller("alice")

    [claim] = client.get("/v1/accounts/acct1/domains").json()["domains"]
    assert claim["grace_ends_at"] is None


# ---------------------------------------------------------------------------
# What the resolver's answers mean
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("answer", ["NXDOMAIN", "NoAnswer"])
def test_no_such_record_is_an_empty_answer_not_a_failure(monkeypatch, answer):
    """Deleting the record produces NXDOMAIN (or NoAnswer, if other records
    remain at the name). That is DNS answering "absent" - the re-check must
    see it as absent, or a deleted record never puts its claim at risk."""
    import dns.resolver

    def resolve(name, rdtype):
        raise getattr(dns.resolver, answer)()

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    assert domains_routes._lookup_txt_records("customer.com") == []


@pytest.mark.parametrize("failure", ["LifetimeTimeout", "NoNameservers"])
def test_a_lookup_that_got_no_answer_still_raises(monkeypatch, failure):
    """Our resolver or the customer's nameservers failing says nothing about
    the record, and must never count against the claim."""
    import dns.resolver
    import dns.exception

    error = getattr(dns.resolver, failure, None) or getattr(dns.exception, failure)

    def resolve(name, rdtype):
        raise error()

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    with pytest.raises(error):
        domains_routes._lookup_txt_records("customer.com")


def test_a_deleted_record_puts_the_claim_at_risk(monkeypatch):
    """End to end through the re-check's observation: NXDOMAIN reads ABSENT."""
    import dns.resolver
    from app import domain_reverification as rv

    def resolve(name, rdtype):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    assert rv.observe("acct1", "customer.com", domains_routes._lookup_txt_records) == rv.ABSENT

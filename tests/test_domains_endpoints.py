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
        domains_routes,
        "PUBLIC_EMAIL_DOMAINS",
        domains_routes.PUBLIC_EMAIL_DOMAINS | {"customer.com"},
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


def test_release_removes_the_claim(db, as_caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com")
    as_caller("alice")

    r = client.delete("/v1/accounts/acct1/domains/customer.com")
    assert r.status_code == 200
    assert r.json() == {"domain": "customer.com", "released": True}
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: release runs the public-provider blocklist on its path parameter, so a "
        "domain added to the blocklist after it was claimed can never be released. "
        "Releasing only ever reduces what an account holds; the check protects nothing "
        "here. Reachable today only by a deploy that grows PUBLIC_EMAIL_DOMAINS, and by "
        "config once DOM-3 moves the list there. Fix with DOM-3 and drop this marker."
    ),
)
def test_a_domain_added_to_the_blocklist_after_it_was_claimed_can_still_be_released(
    db, as_caller, monkeypatch
):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_claim(db, "acct1", "customer.com", verified=True)
    monkeypatch.setattr(
        domains_routes,
        "PUBLIC_EMAIL_DOMAINS",
        domains_routes.PUBLIC_EMAIL_DOMAINS | {"customer.com"},
    )
    as_caller("alice")

    assert client.delete("/v1/accounts/acct1/domains/customer.com").status_code == 200
    assert _stored_claim(db, "acct1", "customer.com") is None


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
        "domain.released",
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

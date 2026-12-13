"""`app/domain_reverification.py` and `POST /v1/internal/domains/reverify` - DOM-5.

docs/design/domain-locking.md §5 and §11.7. What these pin:

- the transition table, row by row, as a pure function;
- a run: only enforcing, due claims are looked up; record present / absent /
  DNS failed each move a claim exactly as §5 says, through the real
  transaction, with the registry kept while at risk and deleted on expiry;
- expiry needs evidence: no run that could not resolve ends a grace period;
- notices: three per at-risk episode - detected, halfway, expired - to billing
  admins only, never repeated, and re-sent under the same id when one failed;
- reconciliation reports and repairs nothing;
- the trigger is closed unless a scheduler identity is configured, and opens
  only to that identity's OIDC token.

The lock-keeps / auto-join-suspends split itself is asserted through
behaviour once DOM-7 and DOM-8 exist (§11.7); here it is the registry document
surviving `at_risk`, which is what the lock will read.
"""

import copy

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth import deps
import app.domain_reverification as rv
import app.routes.v1.domain_reverification as rv_routes
import app.routes.v1.domains as domains_routes
from app.auth.deps import require_bearer_token

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

DAY = 24 * 60 * 60
HOUR = 60 * 60
T0 = 1_800_000_000
GRACE = 14 * DAY
CLAIM = "billing_accounts/acct1/domains/customer.com"
REGISTRY = "verified_domains/customer.com"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def config(monkeypatch):
    """Config as the module reads it; empty means every default."""
    values = {}
    monkeypatch.setattr(rv, "get_config", lambda key, default=None: values.get(key, default))
    return values


@pytest.fixture
def db(config):
    fake = FakeFirestore()
    fake.seed("billing_accounts/acct1", {"name": "Acme", "status": "active"})
    fake.seed("billing_accounts/acct1/members/alice", {"role": "billing_admin", "status": "active"})
    fake.seed("billing_accounts/acct1/members/ann", {"role": "billing_admin", "status": "active"})
    fake.seed("billing_accounts/acct1/members/bob", {"role": "member", "status": "active"})
    fake.seed("billing_accounts/acct1/members/pam", {"role": "billing_admin", "status": "pending"})
    return fake


class _DNS:
    """`lookup` for a run: records per domain, or an exception for all."""

    def __init__(self):
        self.records = {}
        self.error = None
        self.calls = []

    def __call__(self, domain):
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return list(self.records.get(domain, []))


@pytest.fixture
def dns():
    return _DNS()


@pytest.fixture(autouse=True)
def bells(monkeypatch):
    """`notifications.create` calls, with the real function's idempotency: a
    second create under an id already written is a no-op. `fail_for` makes
    one recipient's writes raise."""

    class _Bells:
        def __init__(self):
            self.written = {}  # (identity, id) -> fields
            self.attempts = []
            self.fail_for = set()

        def create(self, identity, notification_id=None, **fields):
            self.attempts.append((identity, notification_id))
            if identity in self.fail_for:
                raise RuntimeError("firestore unavailable")
            self.written.setdefault((identity, notification_id), fields)
            return {"id": notification_id}

        def stages(self):
            return sorted({fields["kind"] for fields in self.written.values()})

        def recipients(self):
            return sorted({identity for identity, _ in self.written})

    bells = _Bells()
    monkeypatch.setattr(rv.notifications, "create", bells.create)
    return bells


@pytest.fixture
def audits(monkeypatch):
    captured = []
    monkeypatch.setattr(rv.logger, "audit", captured.append)
    return captured


def _seed_claim(
    db, status_="verified", account="acct1", domain="customer.com", register=True, **fields
):
    doc = {
        "domain": domain,
        "status": status_,
        "verified": status_ in ("verified", "at_risk"),
        "verified_at": T0 - 30 * DAY,
        "claimed_at": T0 - 31 * DAY,
        "claimed_by": "alice",
        **domains_routes.claim_defaults(),
        "last_checked_at": T0 - 2 * DAY,
        **fields,
    }
    db.seed(f"billing_accounts/{account}/domains/{domain}", doc)
    if register and status_ in ("verified", "at_risk"):
        db.seed(
            f"verified_domains/{domain}",
            {"account_id": account, "domain": domain, "verified_at": 1},
        )
    return doc


def _record(dns, account="acct1", domain="customer.com"):
    dns.records[domain] = ["unrelated", domains_routes._verification_token(account, domain)]


def _claim(db, path=CLAIM):
    return db._store.get(path)


# ---------------------------------------------------------------------------
# The transition table (§5), as a pure function
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data,observation,expected_updates,expected_event",
    [
        pytest.param(
            {"status": "verified", "check_failures": 2},
            rv.PRESENT,
            {"last_checked_at": T0, "check_failures": 0},
            None,
            id="verified-present",
        ),
        pytest.param(
            {"status": "at_risk", "at_risk_since": T0 - DAY, "at_risk_notices": ["detected"]},
            rv.PRESENT,
            {
                "last_checked_at": T0,
                "check_failures": 0,
                "status": "verified",
                "at_risk_since": None,
                "at_risk_notices": [],
            },
            "domain.recovered",
            id="at_risk-present-recovers",
        ),
        pytest.param(
            {"status": "verified", "check_failures": 2},
            rv.DNS_FAILED,
            {"check_failures": 3},
            None,
            id="verified-dns-failed",
        ),
        pytest.param(
            {"status": "at_risk", "at_risk_since": T0 - 100 * DAY},
            rv.DNS_FAILED,
            {"check_failures": 1},
            None,
            id="at_risk-past-grace-dns-failed-is-not-expiry",
        ),
        pytest.param(
            {"status": "verified"},
            rv.ABSENT,
            {
                "status": "at_risk",
                "at_risk_since": T0,
                "at_risk_notices": [],
                "last_checked_at": T0,
                "check_failures": 0,
            },
            "domain.at_risk",
            id="verified-absent",
        ),
        pytest.param(
            {"status": "at_risk", "at_risk_since": T0 - GRACE + 1},
            rv.ABSENT,
            {"last_checked_at": T0, "check_failures": 0},
            None,
            id="at_risk-absent-inside-grace",
        ),
        pytest.param(
            {"status": "at_risk", "at_risk_since": T0 - GRACE},
            rv.ABSENT,
            {
                "status": "revoked",
                "verified": False,
                "revoked_at": T0,
                "revoked_by": rv.ACTOR,
                "last_checked_at": T0,
                "check_failures": 0,
            },
            "domain.enforcement_disabled",
            id="at_risk-absent-grace-over",
        ),
        pytest.param(
            {"status": "at_risk", "at_risk_since": None},
            rv.ABSENT,
            {"at_risk_since": T0, "last_checked_at": T0, "check_failures": 0},
            None,
            id="at_risk-with-no-start-starts-the-clock",
        ),
    ],
)
def test_plan_transition(data, observation, expected_updates, expected_event):
    assert rv.plan_transition(data, observation, T0, GRACE) == (expected_updates, expected_event)


# ---------------------------------------------------------------------------
# A run: which claims are looked at
# ---------------------------------------------------------------------------


def test_a_healthy_claim_is_rechecked_and_nothing_else_happens(db, dns, bells, audits):
    _seed_claim(db, check_failures=1)
    _record(dns)

    summary = rv.run(db, now=T0, lookup=dns)
    assert dns.calls == ["customer.com"]
    claim = _claim(db)
    assert claim["status"] == "verified"
    assert claim["last_checked_at"] == T0
    assert claim["check_failures"] == 0
    assert bells.written == {}
    assert audits == []
    assert summary["checked"] == summary["present"] == 1


@pytest.mark.parametrize("status_", ["pending", "revoked"])
def test_a_claim_that_does_not_enforce_is_not_looked_up(db, dns, status_):
    _seed_claim(db, status_=status_)
    before = copy.deepcopy(db._store)
    rv.run(db, now=T0, lookup=dns)
    assert dns.calls == []
    assert db._store == before


def test_a_claim_checked_within_the_interval_is_not_looked_up(db, dns):
    _seed_claim(db, last_checked_at=T0 - 19 * HOUR)
    rv.run(db, now=T0, lookup=dns)
    assert dns.calls == []


def test_a_daily_trigger_that_fires_early_still_checks(db, dns):
    """23h55m after the last check is due: the interval is shorter than a day
    so scheduler jitter never skips a day."""
    _seed_claim(db, last_checked_at=T0 - (DAY - 5 * 60))
    _record(dns)
    rv.run(db, now=T0, lookup=dns)
    assert dns.calls == ["customer.com"]


def test_a_claim_never_checked_is_due(db, dns):
    _seed_claim(db, last_checked_at=None)
    _record(dns)
    rv.run(db, now=T0, lookup=dns)
    assert dns.calls == ["customer.com"]


def test_a_run_checks_at_most_its_limit_longest_unchecked_first(db, dns, config):
    config["DOMAIN_REVERIFY_MAX_CHECKS"] = "2"
    _seed_claim(db, domain="a.com", last_checked_at=T0 - 2 * DAY)
    _seed_claim(db, domain="b.com", last_checked_at=T0 - 5 * DAY)
    _seed_claim(db, domain="c.com", last_checked_at=None)

    summary = rv.run(db, now=T0, lookup=dns)
    assert sorted(dns.calls) == ["b.com", "c.com"]
    assert summary["remaining"] == 1


def test_a_record_published_for_another_account_does_not_keep_the_claim(db, dns, bells):
    """The same account-scoped token verify demanded."""
    _seed_claim(db)
    _record(dns, account="acct2")
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "at_risk"


# ---------------------------------------------------------------------------
# A run: the transitions
# ---------------------------------------------------------------------------


def test_a_missing_record_puts_the_claim_at_risk_and_keeps_the_lock(db, dns, bells, audits):
    _seed_claim(db)

    summary = rv.run(db, now=T0, lookup=dns)
    claim = _claim(db)
    assert claim["status"] == "at_risk"
    assert claim["verified"] is True
    assert claim["at_risk_since"] == T0
    # The lock: the registry document stays, so the domain is still held.
    assert db._store[REGISTRY]["account_id"] == "acct1"
    assert domains_routes._current_holder(db, "customer.com") == "acct1"
    assert [a["event"] for a in audits] == ["domain.at_risk"]
    assert audits[0]["actor"] == rv.ACTOR
    assert audits[0]["account_id"] == "acct1"
    assert audits[0]["domain"] == "customer.com"
    assert audits[0]["timestamp"] == T0
    assert summary["at_risk"] == 1


def test_a_dns_failure_is_ours_and_never_puts_a_claim_at_risk(db, dns, bells, audits):
    _seed_claim(db)
    dns.error = RuntimeError("SERVFAIL")

    rv.run(db, now=T0, lookup=dns)
    claim = _claim(db)
    assert claim["status"] == "verified"
    assert claim["check_failures"] == 1
    assert claim["last_checked_at"] == T0 - 2 * DAY  # so the next run tries again
    assert bells.written == {} and audits == []


def test_weeks_of_dns_failure_never_end_a_grace_period(db, dns, bells, audits):
    """Expiry needs a run that resolved and still found nothing."""
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - 13 * DAY)
    dns.error = RuntimeError("SERVFAIL")

    for day in range(30):
        rv.run(db, now=T0 + day * DAY, lookup=dns)
    claim = _claim(db)
    assert claim["status"] == "at_risk"
    assert claim["check_failures"] == 30
    assert REGISTRY in db._store
    assert "domain.enforcement_disabled" not in [a["event"] for a in audits]


def test_the_record_returning_inside_the_grace_period_recovers_the_claim(db, dns, bells, audits):
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - 3 * DAY, at_risk_notices=["detected"])
    _record(dns)

    summary = rv.run(db, now=T0, lookup=dns)
    claim = _claim(db)
    assert claim["status"] == "verified"
    assert claim["at_risk_since"] is None
    assert claim["at_risk_notices"] == []
    assert [a["event"] for a in audits] == ["domain.recovered"]
    assert summary["recovered"] == 1


def test_a_grace_period_run_out_lifts_the_lock(db, dns, bells, audits):
    _seed_claim(
        db, status_="at_risk", at_risk_since=T0 - GRACE, at_risk_notices=["detected", "halfway"]
    )

    summary = rv.run(db, now=T0, lookup=dns)
    claim = _claim(db)
    assert claim["status"] == "revoked"
    assert claim["verified"] is False
    assert claim["revoked_by"] == rv.ACTOR
    assert claim["revoked_at"] == T0
    assert REGISTRY not in db._store
    # Neither the registry nor the old query holds it any more.
    assert domains_routes._current_holder(db, "customer.com") is None
    assert [a["event"] for a in audits] == ["domain.enforcement_disabled"]
    assert summary["disabled"] == 1


def test_expiry_never_deletes_another_accounts_registry_document(db, dns):
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - GRACE, register=False)
    db.seed(REGISTRY, {"account_id": "acct9", "domain": "customer.com", "verified_at": 1})

    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "revoked"
    assert db._store[REGISTRY]["account_id"] == "acct9"


def test_the_grace_period_is_config(db, dns, config):
    config["DOMAIN_REVERIFY_GRACE_DAYS"] = "3"
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - 3 * DAY)
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "revoked"


@pytest.mark.parametrize("bad", ["0", "-5", "fourteen", ""])
def test_a_bad_grace_period_falls_back_to_the_default_not_to_zero(db, dns, config, bad):
    """A typo must not revoke every at-risk claim on its next run."""
    config["DOMAIN_REVERIFY_GRACE_DAYS"] = bad
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - DAY)
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "at_risk"
    assert rv.grace_seconds() == GRACE


def test_a_claim_released_mid_run_is_skipped(db, dns, bells, audits):
    """The run read it, then its admin released it before the transition
    committed. Nothing is written, audited or sent for a claim that is gone."""
    _seed_claim(db)
    db.interleave(lambda: db._store.pop(CLAIM))

    summary = rv.run(db, now=T0, lookup=dns)
    assert CLAIM not in db._store
    assert audits == []
    assert bells.written == {}
    assert summary["skipped"] == 1


def test_a_claim_reverified_by_its_admin_mid_run_is_left_alone(db, dns, audits, bells):
    """at_risk when the run read it; verified again (by the route) before the
    run's own transition committed. The run stands down."""
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - GRACE)

    def _admin_reverifies():
        db._store[CLAIM] = {**db._store[CLAIM], "status": "verified", "at_risk_since": None}

    db.interleave(_admin_reverifies)
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "verified"
    assert REGISTRY in db._store
    assert audits == []
    # Nor any notice from the at-risk state the run saw and did not write.
    assert bells.written == {}


def test_a_lapsed_claim_can_be_verified_again_and_starts_clean(db, dns, monkeypatch):
    """After expiry the domain is free; publishing the record and verifying
    again restores the claim with no leftover at-risk episode or revocation."""
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - GRACE, at_risk_notices=["detected"])
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["status"] == "revoked"

    app = FastAPI()
    app.include_router(domains_routes.router)
    monkeypatch.setattr(domains_routes, "_get_firestore_client", firestore_client_double(db))
    monkeypatch.setattr(
        domains_routes,
        "_lookup_txt_records",
        lambda d: [domains_routes._verification_token("acct1", d)],
    )
    app.dependency_overrides[require_bearer_token] = lambda: {"sub": "alice"}

    r = TestClient(app).post("/v1/accounts/acct1/domains/customer.com/verify")
    assert r.status_code == 200
    claim = _claim(db)
    assert claim["status"] == "verified"
    assert claim["verified"] is True
    assert claim["at_risk_since"] is None
    assert claim["at_risk_notices"] == []
    assert claim["revoked_at"] is None and claim["revoked_by"] is None
    assert db._store[REGISTRY]["account_id"] == "acct1"


# ---------------------------------------------------------------------------
# Notices: detected, halfway, expired - once each
# ---------------------------------------------------------------------------


def test_detection_bells_every_active_billing_admin_and_nobody_else(db, dns, bells):
    _seed_claim(db)
    rv.run(db, now=T0, lookup=dns)

    assert bells.recipients() == ["alice", "ann"]
    assert bells.stages() == ["domain.detected"]
    fields = next(iter(bells.written.values()))
    assert fields["severity"] == "action"
    assert fields["target"] == rv.DOMAINS_PAGE
    # The Domains section lives on Billing; Settings has none.
    assert fields["target"] == {"url": "/studio/billing.html"}
    assert "opteryx-domain-verification.customer.com" in fields["body"]
    assert _claim(db)["at_risk_notices"] == ["detected"]


@pytest.mark.parametrize("auto_join", [True, False])
def test_the_detection_notice_mentions_auto_join_only_if_it_was_on(db, dns, bells, auto_join):
    _seed_claim(db, auto_join=auto_join)
    rv.run(db, now=T0, lookup=dns)
    body = next(iter(bells.written.values()))["body"]
    assert ("joined to this account automatically" in body) is auto_join
    assert "locked to this account for 14 days" in body


def test_a_whole_episode_sends_three_notices_never_more(db, dns, bells):
    """Daily runs from detection to expiry: detected on day 0, halfway on day 7,
    expired on day 14, then silence."""
    _seed_claim(db)
    for day in range(20):
        rv.run(db, now=T0 + day * DAY, lookup=dns)

    assert bells.stages() == ["domain.detected", "domain.expired", "domain.halfway"]
    per_admin = [i for i, _ in bells.attempts if i == "alice"]
    assert len(per_admin) == 3
    assert _claim(db)["status"] == "revoked"


def test_the_halfway_notice_goes_out_even_between_checks(db, dns, bells):
    """Reaching halfway is a matter of time, not of a check landing on it."""
    _seed_claim(
        db,
        status_="at_risk",
        at_risk_since=T0 - 7 * DAY,
        at_risk_notices=["detected"],
        last_checked_at=T0 - HOUR,
    )
    rv.run(db, now=T0, lookup=dns)
    assert dns.calls == []
    assert bells.stages() == ["domain.halfway"]


def test_a_notice_that_failed_is_sent_next_run_under_the_same_id(db, dns, bells):
    _seed_claim(db)
    bells.fail_for = {"ann"}
    rv.run(db, now=T0, lookup=dns)
    assert _claim(db)["at_risk_notices"] == []  # not every admin heard

    bells.fail_for = set()
    rv.run(db, now=T0 + HOUR, lookup=dns)
    assert _claim(db)["at_risk_notices"] == ["detected"]
    ids = {nid for _, nid in bells.attempts}
    assert len(ids) == 1  # alice's retry addressed the bell she already had
    assert bells.recipients() == ["alice", "ann"]


def test_a_recovered_and_lost_again_domain_starts_a_new_episode(db, dns, bells):
    _seed_claim(db)
    rv.run(db, now=T0, lookup=dns)  # lost
    _record(dns)
    rv.run(db, now=T0 + DAY, lookup=dns)  # back
    dns.records = {}
    rv.run(db, now=T0 + 2 * DAY, lookup=dns)  # lost again

    detected = [nid for (who, nid) in bells.written if who == "alice"]
    assert len(detected) == 2
    assert len(set(detected)) == 2


def test_an_admins_own_release_sends_no_expiry_notice(db, dns, bells):
    """Only a claim this job revoked has an expiry to announce."""
    _seed_claim(db, status_="revoked", revoked_by="alice", at_risk_since=T0 - DAY)
    rv.run(db, now=T0, lookup=dns)
    assert bells.written == {}


def test_a_claim_revoked_between_runs_gets_only_the_outcome(db, dns, bells):
    _seed_claim(db, status_="at_risk", at_risk_since=T0 - GRACE, at_risk_notices=[])
    rv.run(db, now=T0, lookup=dns)
    assert bells.stages() == ["domain.expired"]


# ---------------------------------------------------------------------------
# Reconciliation
# ---------------------------------------------------------------------------


def test_divergence_is_counted_and_nothing_is_repaired(db, dns):
    _record(dns, domain="a.com")
    _record(dns, domain="b.com")
    # Enforcing, no registry document.
    _seed_claim(db, domain="a.com", register=False, last_checked_at=T0)
    # Registry document naming another account.
    _seed_claim(db, domain="b.com", register=False, last_checked_at=T0)
    db.seed("verified_domains/b.com", {"account_id": "acct9", "domain": "b.com", "verified_at": 1})
    # Registry document with nothing behind it.
    db.seed("verified_domains/c.com", {"account_id": "acct1", "domain": "c.com", "verified_at": 1})
    before = copy.deepcopy(db._store)

    summary = rv.run(db, now=T0, lookup=dns)
    assert summary["divergences"] == 4  # a; b both ways; c
    assert db._store == before


def test_a_consistent_store_reports_no_divergence(db, dns):
    _seed_claim(db, last_checked_at=T0)
    assert rv.run(db, now=T0, lookup=dns)["divergences"] == 0


# ---------------------------------------------------------------------------
# The trigger
# ---------------------------------------------------------------------------

SCHEDULER_SUB = "104857600000000000077"

trigger_app = FastAPI()
trigger_app.include_router(rv_routes.router)
trigger = TestClient(trigger_app)


@pytest.fixture
def oidc(monkeypatch, db):
    settings = {deps.REVERIFY_CALLER_SUBS_KEY: SCHEDULER_SUB}
    monkeypatch.setattr(deps, "get_config", lambda key, default=None: settings.get(key, default))
    verified = []

    def _verify(token, audience):
        verified.append((token, audience))
        if not token.startswith("good-"):
            raise ValueError("Could not verify token signature.")
        return {"sub": token[len("good-") :], "email": "scheduler@example.iam.gserviceaccount.com"}

    monkeypatch.setattr(deps, "verify_google_identity", _verify)
    runs = []
    monkeypatch.setattr(rv_routes, "_get_firestore_client", firestore_client_double(db))
    monkeypatch.setattr(
        rv_routes.domain_reverification, "run", lambda db_: runs.append(db_) or {"checked": 0}
    )
    return {"settings": settings, "verified": verified, "runs": runs}


def _post(token=None, **headers):
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return trigger.post("/v1/internal/domains/reverify", headers=headers)


def test_the_scheduler_runs_it(oidc, db):
    r = _post(f"good-{SCHEDULER_SUB}")
    assert r.status_code == 200
    assert r.json() == {"checked": 0}
    assert oidc["runs"] == [db]
    assert oidc["verified"] == [(f"good-{SCHEDULER_SUB}", deps.DEFAULT_REVERIFY_OIDC_AUDIENCE)]


def test_with_no_scheduler_configured_it_is_closed_before_any_token_is_read(oidc):
    oidc["settings"].pop(deps.REVERIFY_CALLER_SUBS_KEY)
    r = _post(f"good-{SCHEDULER_SUB}")
    assert r.status_code == 403
    assert oidc["verified"] == []
    assert oidc["runs"] == []


@pytest.mark.parametrize(
    "token,code",
    [
        pytest.param(None, 401, id="no-token"),
        pytest.param("forged", 401, id="bad-signature"),
        pytest.param("good-104857600000000000001", 403, id="another-service-account"),
    ],
)
def test_anyone_else_is_refused(oidc, token, code):
    assert _post(token).status_code == code
    assert oidc["runs"] == []


def test_the_shared_notification_secret_does_not_open_it(oidc, monkeypatch):
    """Every notification producer, the customer-SQL worker included, holds that
    secret. It must not be able to start a job that can lift a lock."""
    monkeypatch.setattr(deps, "get_secret_value", lambda name: "s3cret")
    assert _post(**{"X-Admin-Token": "s3cret"}).status_code == 401
    assert oidc["runs"] == []


def test_an_email_in_the_allow_list_matches_nothing(oidc):
    oidc["settings"][deps.REVERIFY_CALLER_SUBS_KEY] = "scheduler@example.iam.gserviceaccount.com"
    assert _post("good-scheduler@example.iam.gserviceaccount.com").status_code == 403
    assert oidc["runs"] == []


def test_a_user_token_does_not_open_it(oidc):
    """`require_bearer_token` is not this route's gate - overriding it must not
    let a signed-in user through."""
    trigger_app.dependency_overrides[require_bearer_token] = lambda: {"sub": "alice"}
    try:
        assert _post("a-user-jwt").status_code == 401
    finally:
        trigger_app.dependency_overrides.pop(require_bearer_token, None)
    assert oidc["runs"] == []

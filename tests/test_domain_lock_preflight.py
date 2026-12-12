"""`scripts/domain_lock_preflight.py` - the read-only count before M4."""

import importlib.util
import os

from app import domain_claims
from app.billing_accounts import ROLE_SERVICE_ACCOUNT

from tests.fakes import FakeFirestore

_SPEC = importlib.util.spec_from_file_location(
    "domain_lock_preflight",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "domain_lock_preflight.py"),
)
script = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(script)


def _claim(db, account, domain, status_="verified", register=True):
    db.seed(
        f"billing_accounts/{account}/domains/{domain}",
        {
            "domain": domain,
            "status": status_,
            "verified": status_ != "pending",
            **domain_claims.claim_defaults(),
        },
    )
    if register:
        db.seed(f"verified_domains/{domain}", {"account_id": account, "domain": domain})


def _member(db, account, identity, status_="active", email=None, role="member"):
    db.seed(
        f"billing_accounts/{account}/members/{identity}",
        {"identity": identity, "role": role, "status": status_},
    )
    db.seed(f"clients/{identity}", {"name": identity})
    if email:
        db.seed(f"clients/{identity}/identities/g", {"email": email})


def _world():
    db = FakeFirestore()
    _claim(db, "holder", "customer.com")
    _claim(db, "other", "partner.org", register=False)  # M2 not run for it
    _claim(db, "third", "pending.net", status_="pending", register=False)
    _member(db, "holder", "boss", email="boss@customer.com")
    _member(db, "acct1", "ginny", status_="pending", email="ginny@customer.com")
    _member(db, "acct1", "dave", email="dave@customer.com")
    _member(db, "acct1", "erin", email="erin@elsewhere.org")
    _member(db, "acct1", "ghost")
    _member(db, "acct1", "bot", role=ROLE_SERVICE_ACCOUNT)  # no email by design
    db.seed("clients/reserved", {"status": "reserved"})  # a reserved name, not a person
    return db


def test_the_survey():
    result = script.survey(_world())

    assert result["enforcing"] == [
        ("customer.com", "holder", "verified"),
        ("partner.org", "other", "verified"),
    ]
    assert result["unregistered"] == [("partner.org", "other")]
    assert result["pending_fail"] == [("ginny", "acct1", "domain_locked")]
    assert result["locked_elsewhere"] == [("dave", "acct1", "domain_locked")]
    assert result["no_email"] == ["ghost"]


def test_unregistered_claims_fail_the_preflight(capsys):
    assert script.report(script.survey(_world())) == 1
    assert "NOT READY" in capsys.readouterr().out


def test_a_clean_world_passes(capsys):
    db = FakeFirestore()
    _claim(db, "holder", "customer.com")
    _member(db, "holder", "boss", email="boss@customer.com")
    assert script.report(script.survey(db)) == 0


def test_it_writes_nothing():
    db = _world()
    before = dict(db._store)
    script.survey(db)
    assert dict(db._store) == before

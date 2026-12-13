"""The public API reference for the domain routes says what the code does.

`app.routes.v1.domain_docs` is prose, so it can drift. These check the parts
that are facts in the code - limits, states, codes, which routes are public -
so changing one of them fails here until the reference says so too.
"""

import re

from fastapi.routing import APIRoute

from app import domain_claims
from app.docs import DOCS_PUBLIC_FLAG
from app.routes.v1 import domain_affected
from app.routes.v1 import domain_docs
from app.routes.v1 import domain_join
from app.routes.v1 import domains

ROUTERS = (domains.router, domain_join.router, domain_affected.router)

PUBLIC = {
    ("GET", "/v1/accounts/{account_id}/domains"): domain_docs.LIST_DOMAINS,
    ("POST", "/v1/accounts/{account_id}/domains"): domain_docs.CLAIM_DOMAIN,
    ("POST", "/v1/accounts/{account_id}/domains/{domain}/verify"): domain_docs.VERIFY_DOMAIN,
    ("PATCH", "/v1/accounts/{account_id}/domains/{domain}"): domain_docs.UPDATE_POLICY,
    ("DELETE", "/v1/accounts/{account_id}/domains/{domain}"): domain_docs.RELEASE_DOMAIN,
    ("GET", "/v1/accounts/{account_id}/domains/{domain}/affected"): domain_docs.LIST_AFFECTED,
    (
        "POST",
        "/v1/accounts/{account_id}/domains/{domain}/affected/{identity}",
    ): domain_docs.ACT_ON_AFFECTED,
    ("POST", "/v1/domains/self-join"): domain_docs.SELF_JOIN,
    ("GET", "/v1/domains/me"): domain_docs.MY_DOMAIN,
    ("GET", "/v1/domains/lookup"): domain_docs.LOOKUP_DOMAIN,
}


def _routes():
    return {
        (method, route.path): route
        for router in ROUTERS
        for route in router.routes
        if isinstance(route, APIRoute)
        for method in route.methods
    }


def _text(key):
    return PUBLIC[key]["description"]


def test_every_domain_route_is_documented_and_tagged():
    routes = _routes()
    assert set(routes) == set(PUBLIC), "a domain route was added or removed: document it"
    for key, route in routes.items():
        assert route.openapi_extra.get(DOCS_PUBLIC_FLAG) is True, key
        assert route.description == PUBLIC[key]["description"], key
        assert route.summary == PUBLIC[key]["summary"], key
        assert route.tags == ["Domains"], key


def test_no_internal_references_leak_into_the_public_text():
    for key, meta in PUBLIC.items():
        text = meta["description"]
        assert not re.search(r"§|DOM-\d|domain-locking\.md|MY_[A-Z]", text), key


def test_the_policy_limits_match_the_code():
    text = _text(("PATCH", "/v1/accounts/{account_id}/domains/{domain}"))
    assert f"at most {domains.MAX_DEFAULT_WORKSPACES}" in text
    assert f"at most {domains.MAX_GUEST_ALLOWLIST}" in text
    assert domains.DOMAIN_DEFAULT_ROLES == frozenset({"member"})
    assert "Only `member`" in text


def test_the_record_name_matches_the_code():
    assert f"`{domains.TXT_RECORD_PREFIX}.<domain>`" in domain_docs.LIST_DOMAINS["description"]


def test_every_me_state_is_documented():
    text = _text(("GET", "/v1/domains/me"))
    states = {v for k, v in vars(domain_join).items() if k.startswith("MY_")}
    assert states
    for state in states:
        assert f"`{state}`" in text, state


def test_every_lock_denial_is_documented():
    text = _text(("POST", "/v1/domains/self-join"))
    codes = {
        v
        for k, v in vars(domain_claims.DomainDenialReason).items()
        if not k.startswith("_") and isinstance(v, str)
    }
    assert codes == {"email_unusable", "domain_locked", "conflicting_claims", "claim_unavailable"}
    for code in codes:
        assert f"`{code}`" in text, code


def test_every_migration_blocker_is_documented():
    text = _text(("GET", "/v1/accounts/{account_id}/domains/{domain}/affected"))
    for code in (
        domain_affected.BLOCKER_UNCONFIRMED,
        domain_affected.BLOCKER_SOLE_ADMIN,
        domain_affected.BLOCKER_CONTACT,
    ):
        assert f"`{code}`" in text, code


def test_the_lookup_rate_limit_matches_the_code():
    text = _text(("GET", "/v1/domains/lookup"))
    per_minute = domain_join.LOOKUP_RATE_LIMIT * 60 // domain_join.LOOKUP_RATE_WINDOW_SECONDS
    assert f"{per_minute} a minute" in text


def test_the_routes_the_lock_changes_say_so():
    from app.routes.v1 import accounts
    from app.routes.v1 import members

    for router, path, meta in (
        (accounts.router, "/v1/accounts", domain_docs.CREATE_ACCOUNT),
        (members.router, "/v1/accounts/{account_id}/members", domain_docs.INVITE_MEMBER),
        (members.router, "/v1/accounts/{account_id}/members/{identity}/accept", domain_docs.ACCEPT_INVITE),
    ):
        [route] = [r for r in router.routes if isinstance(r, APIRoute) and r.path == path and "POST" in r.methods]
        assert route.description == meta["description"], path
        assert "`domain_locked`" in route.description, path
        assert "{" + "_DENIALS}" not in route.description, path

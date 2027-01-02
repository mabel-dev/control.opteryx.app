"""Tests for `app/idp_policy.py::evaluate` - the rule itself.

This is the function every authentication path in authenticate.opteryx will
call at token mint, so the reason-code matrix here is the specification of
what "restrict this account to our Entra tenant" actually means.

Two properties are worth stating up front because they are what the tests are
really pinning:

- **Absence is denial, not a pass.** A policy that requires a tenant denies a
  context that carries no tenant. Anything else means "we could not tell"
  quietly becomes "allowed", which is the failure mode this whole design
  exists to avoid.
- **One reason per denial.** A caller learns the first thing that
  disqualified it and no more, so denials cannot be used to enumerate an
  account's allowlist.
"""

import time

import pytest

from app.idp_policy import METHOD_MACHINE
from app.idp_policy import METHOD_OAUTH
from app.idp_policy import METHOD_PASSWORD
from app.idp_policy import METHOD_REFRESH
from app.idp_policy import MICROSOFT_CONSUMER_TENANT
from app.idp_policy import AuthContext
from app.idp_policy import DenialReason
from app.idp_policy import evaluate
from app.idp_policy import normalize_policy
from app.idp_policy import preview
from app.idp_policy import validate_policy

TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
OTHER_TENANT = "11111111-2222-3333-4444-555555555555"


def aad_policy(**overrides) -> dict:
    """A typical customer policy: Microsoft only, one named tenant, enforced."""
    policy = {
        "version": 1,
        "enforced": True,
        "providers": ["microsoft"],
        "microsoft": {"tenants": [TENANT], "allow_personal_accounts": False},
    }
    policy.update(overrides)
    return policy


def ms_context(**overrides) -> AuthContext:
    base = {
        "method": METHOD_OAUTH,
        "provider": "microsoft",
        "tenant": TENANT,
        "email": "user@customer.com",
        "amr": ("pwd", "mfa"),
        "auth_time": int(time.time()),
        "policy_version": 1,
    }
    base.update(overrides)
    return AuthContext(**base)


# ---------------------------------------------------------------------------
# No policy
# ---------------------------------------------------------------------------


def test_no_policy_allows_everything():
    assert evaluate(None, AuthContext.unknown()).allowed
    assert evaluate({}, ms_context()).allowed


# ---------------------------------------------------------------------------
# The core case
# ---------------------------------------------------------------------------


def test_right_tenant_allowed():
    assert evaluate(aad_policy(), ms_context()).allowed


def test_wrong_tenant_denied():
    decision = evaluate(aad_policy(), ms_context(tenant=OTHER_TENANT))
    assert decision.denied
    assert decision.reason == DenialReason.TENANT_NOT_ALLOWED


def test_missing_tenant_denied():
    """The context could not establish a tenant. That is a denial, not a pass -
    it is exactly the state a sign-in produces when nothing captured `tid`."""
    decision = evaluate(aad_policy(), ms_context(tenant=None))
    assert decision.denied
    assert decision.reason == DenialReason.TENANT_NOT_ALLOWED


def test_tenant_comparison_is_case_insensitive():
    assert evaluate(aad_policy(), ms_context(tenant=TENANT.upper())).allowed


def test_google_signin_denied_when_microsoft_required():
    decision = evaluate(aad_policy(), ms_context(provider="google", tenant="customer.com"))
    assert decision.denied
    assert decision.reason == DenialReason.PROVIDER_NOT_ALLOWED


def test_personal_microsoft_account_denied():
    """A consumer account signing in through `common` otherwise looks like any
    other Entra user - it has to be recognized by its tenant id."""
    decision = evaluate(aad_policy(), ms_context(tenant=MICROSOFT_CONSUMER_TENANT))
    assert decision.denied
    assert decision.reason == DenialReason.PERSONAL_ACCOUNT


def test_personal_account_allowed_when_opted_in():
    policy = aad_policy(
        microsoft={"tenants": [TENANT], "allow_personal_accounts": True}
    )
    assert evaluate(policy, ms_context(tenant=MICROSOFT_CONSUMER_TENANT)).allowed


# ---------------------------------------------------------------------------
# The other three doors to a token
# ---------------------------------------------------------------------------


def test_password_login_denied_when_disabled():
    """Without this the AAD requirement is decorative for any account whose
    members also have passwords."""
    policy = aad_policy(allow_password_auth=False)
    decision = evaluate(policy, AuthContext(method=METHOD_PASSWORD, provider="credentials"))
    assert decision.denied
    assert decision.reason == DenialReason.PROVIDER_NOT_ALLOWED


def test_password_denied_by_its_own_rule_when_provider_permitted():
    policy = aad_policy(
        providers=["microsoft", "credentials"], allow_password_auth=False
    )
    decision = evaluate(policy, AuthContext(method=METHOD_PASSWORD, provider="credentials"))
    assert decision.denied
    assert decision.reason == DenialReason.PASSWORD_AUTH_DISABLED


def test_machine_credentials_denied_when_disallowed():
    policy = aad_policy(providers=[], machine_credentials={"allowed": False})
    decision = evaluate(policy, AuthContext(method=METHOD_MACHINE))
    assert decision.denied
    assert decision.reason == DenialReason.MACHINE_CREDENTIALS_DISABLED


def test_machine_credentials_allowed_skip_assertion_checks():
    """A PAT carries no IdP assertion by construction, so MFA and auth-age
    cannot apply to it. Whether it may exist at all is the only question."""
    policy = aad_policy(providers=[], require_mfa=True, max_auth_age_hours=1)
    assert evaluate(policy, AuthContext(method=METHOD_MACHINE)).allowed


def test_provider_rules_are_for_people_not_machines():
    """A PAT has no identity provider, so requiring one must not refuse it: that
    is what `machine_credentials` is for."""
    assert evaluate(aad_policy(), AuthContext(method=METHOD_MACHINE)).allowed


@pytest.mark.parametrize(
    "rules, context, reason",
    [
        ({"billing_admin_only": True}, {"role": "billing_admin"}, None),
        ({"billing_admin_only": True}, {"role": "member"}, DenialReason.MACHINE_ADMIN_ONLY),
        ({"billing_admin_only": True}, {}, DenialReason.MACHINE_ADMIN_ONLY),
        ({"max_ttl_days": 90}, {"credential_ttl_days": 90.0}, None),
        ({"max_ttl_days": 90}, {"credential_ttl_days": 91.0}, DenialReason.MACHINE_TTL_TOO_LONG),
        ({"max_ttl_days": 90}, {"credential_ttl_days": float("inf")}, DenialReason.MACHINE_TTL_TOO_LONG),
        ({"max_ttl_days": 90}, {}, None),  # a federated workload stores no secret
    ],
)
def test_machine_credential_limits(rules, context, reason):
    policy = aad_policy(machine_credentials=rules)
    assert evaluate(policy, AuthContext(method=METHOD_MACHINE, **context)).reason == reason


def test_max_session_hours():
    policy = aad_policy(max_session_hours=8)
    now = int(time.time())

    def refresh(start):
        return evaluate(policy, ms_context(method=METHOD_REFRESH, session_start=start), now=now)

    assert refresh(now - 7 * 3600).allowed
    assert refresh(now - 9 * 3600).reason == DenialReason.SESSION_TOO_LONG
    assert refresh(None).reason == DenialReason.SESSION_TOO_LONG


def test_unknown_context_denied():
    """A mint path that has not been taught about AuthContext must fail safe."""
    decision = evaluate(aad_policy(), AuthContext.unknown())
    assert decision.denied
    assert decision.reason == DenialReason.CONTEXT_UNKNOWN


# ---------------------------------------------------------------------------
# Assurance
# ---------------------------------------------------------------------------


def test_mfa_required():
    policy = aad_policy(require_mfa=True)
    assert evaluate(policy, ms_context()).allowed
    decision = evaluate(policy, ms_context(amr=("pwd",)))
    assert decision.denied
    assert decision.reason == DenialReason.MFA_REQUIRED


def test_auth_age_expiry():
    policy = aad_policy(max_auth_age_hours=12)
    now = int(time.time())
    assert evaluate(policy, ms_context(auth_time=now - 3600), now=now).allowed

    decision = evaluate(policy, ms_context(auth_time=now - 13 * 3600), now=now)
    assert decision.denied
    assert decision.reason == DenialReason.AUTH_TOO_OLD


def test_auth_age_denied_when_unknown():
    policy = aad_policy(max_auth_age_hours=12)
    decision = evaluate(policy, ms_context(auth_time=None))
    assert decision.denied
    assert decision.reason == DenialReason.AUTH_TOO_OLD


# ---------------------------------------------------------------------------
# Session invalidation on policy change
# ---------------------------------------------------------------------------


def test_refresh_under_stale_policy_version_denied():
    """A 28-day refresh session must not outlive the policy it was issued
    under. Without this, tightening a policy takes four weeks to take full
    effect."""
    policy = aad_policy(version=3)
    decision = evaluate(policy, ms_context(method=METHOD_REFRESH, policy_version=2))
    assert decision.denied
    assert decision.reason == DenialReason.POLICY_VERSION_STALE


def test_refresh_at_current_version_allowed():
    policy = aad_policy(version=3)
    assert evaluate(policy, ms_context(method=METHOD_REFRESH, policy_version=3)).allowed


def test_refresh_with_no_recorded_version_denied():
    policy = aad_policy(version=3)
    decision = evaluate(policy, ms_context(method=METHOD_REFRESH, policy_version=None))
    assert decision.denied
    assert decision.reason == DenialReason.POLICY_VERSION_STALE


def test_fresh_oauth_is_not_subject_to_version_check():
    """Only refresh carries a version from issue time; an interactive sign-in
    is being evaluated against the current policy by definition."""
    assert evaluate(aad_policy(version=9), ms_context(policy_version=None)).allowed


# ---------------------------------------------------------------------------
# Audit-only rollout
# ---------------------------------------------------------------------------


def test_unenforced_policy_allows_but_reports():
    policy = aad_policy(enforced=False)
    decision = evaluate(policy, ms_context(tenant=OTHER_TENANT))
    assert decision.allowed
    assert decision.would_deny
    assert decision.reason == DenialReason.TENANT_NOT_ALLOWED


def test_enforced_policy_denies_the_same_context():
    decision = evaluate(aad_policy(enforced=True), ms_context(tenant=OTHER_TENANT))
    assert decision.denied
    assert not decision.would_deny


# ---------------------------------------------------------------------------
# Google + email domains
# ---------------------------------------------------------------------------


def test_google_hosted_domain():
    policy = {
        "version": 1,
        "enforced": True,
        "providers": ["google"],
        "google": {"hosted_domains": ["customer.com"]},
    }
    ctx = AuthContext(method=METHOD_OAUTH, provider="google", tenant="customer.com")
    assert evaluate(policy, ctx).allowed

    decision = evaluate(policy, AuthContext(method=METHOD_OAUTH, provider="google", tenant="gmail.com"))
    assert decision.denied
    assert decision.reason == DenialReason.DOMAIN_NOT_ALLOWED


def test_email_domain_restriction():
    policy = aad_policy(email_domains=["customer.com"])
    assert evaluate(policy, ms_context(email="user@customer.com")).allowed

    decision = evaluate(policy, ms_context(email="guest@gmail.com"))
    assert decision.denied
    assert decision.reason == DenialReason.DOMAIN_NOT_ALLOWED
    assert evaluate(policy, ms_context(email=None)).reason == DenialReason.DOMAIN_NOT_ALLOWED


def test_a_microsoft_address_proves_nothing_without_a_named_tenant():
    """Any directory's administrator can set a user's address to anything."""
    policy = {"version": 1, "enforced": True, "email_domains": ["customer.com"]}
    decision = evaluate(policy, ms_context(tenant=OTHER_TENANT, email="boss@customer.com"))
    assert decision.reason == DenialReason.DOMAIN_NOT_ALLOWED
    google = AuthContext(method=METHOD_OAUTH, provider="google", email="a@customer.com")
    assert evaluate(policy, google).allowed


# ---------------------------------------------------------------------------
# normalize / validate
# ---------------------------------------------------------------------------


def test_normalize_returns_none_for_absent_policy():
    assert normalize_policy(None) is None
    assert normalize_policy({}) is None


def test_normalize_lowercases_identifiers():
    normalized = normalize_policy(
        {"providers": ["Microsoft"], "microsoft": {"tenants": [TENANT.upper()]}}
    )
    assert normalized["providers"] == ["microsoft"]
    assert normalized["microsoft"]["tenants"] == [TENANT]


def test_validate_rejects_microsoft_without_tenants():
    """Requiring Microsoft but naming no tenant accepts every Entra directory
    in the world - almost certainly not what the operator meant."""
    problems = validate_policy({"providers": ["microsoft"], "microsoft": {"tenants": []}})
    assert any("at least one tenant" in p for p in problems)


def test_validate_rejects_unknown_provider():
    problems = validate_policy({"providers": ["okta"]})
    assert any("unsupported provider" in p for p in problems)


@pytest.mark.parametrize("field", ["max_auth_age_hours", "max_session_hours"])
def test_validate_rejects_nonpositive_durations(field):
    assert validate_policy({field: 0})
    assert validate_policy({field: -1})
    assert not validate_policy({field: 8})


def test_validate_accepts_a_realistic_policy():
    assert validate_policy(aad_policy()) == []


# ---------------------------------------------------------------------------
# preview
# ---------------------------------------------------------------------------


def test_preview_splits_members_three_ways():
    members = [
        {
            "identity": "alice",
            "role": "billing_admin",
            "last_auth": {"provider": "microsoft", "tenant": TENANT},
        },
        {
            "identity": "bob",
            "role": "member",
            "last_auth": {"provider": "google", "tenant": "customer.com"},
        },
        {"identity": "carol", "role": "member"},
    ]
    result = preview(aad_policy(), members)

    assert [e["identity"] for e in result["allowed"]] == ["alice"]
    assert [e["identity"] for e in result["denied"]] == ["bob"]
    assert [e["identity"] for e in result["unknown"]] == ["carol"]
    assert result["summary"] == {"allowed": 1, "denied": 1, "unknown": 1, "total": 3}


def test_preview_reports_why_each_member_would_be_denied():
    members = [
        {"identity": "bob", "role": "member", "last_auth": {"provider": "google"}},
    ]
    assert preview(aad_policy(), members)["denied"][0]["reason"] == (
        DenialReason.PROVIDER_NOT_ALLOWED
    )


def test_preview_does_not_hold_an_old_sign_in_against_anyone():
    last = {"provider": "microsoft", "tenant": TENANT, "auth_time": 1}
    members = [{"identity": "alice", "role": "billing_admin", "last_auth": last}]
    assert len(preview(aad_policy(max_auth_age_hours=12), members)["allowed"]) == 1


def test_preview_ignores_enforced_flag():
    """The operator is asking what the rules say, not what the current rollout
    mode would do with them."""
    members = [
        {"identity": "bob", "role": "member", "last_auth": {"provider": "google"}},
    ]
    result = preview(aad_policy(enforced=False), members)
    assert len(result["denied"]) == 1


def test_preview_never_guesses_for_members_without_an_assertion():
    """A member we have never seen sign in is `unknown`. Counting them as
    allowed hides a lockout; counting them as denied invents one."""
    result = preview(aad_policy(), [{"identity": "carol", "role": "billing_admin"}])
    assert result["allowed"] == []
    assert result["denied"] == []
    assert [e["identity"] for e in result["unknown"]] == ["carol"]

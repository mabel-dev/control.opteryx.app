"""Tests for app/billing_accounts.py's Firestore doc-shape helpers."""

import pytest

from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.billing_accounts import HOUSE_ACCOUNT_ID
from app.billing_accounts import INVITE_TTL_MS
from app.billing_accounts import LIMITED_PLANS
from app.billing_accounts import PLANS
from app.billing_accounts import effective_plan
from app.billing_accounts import new_account_doc
from app.billing_accounts import new_member_doc
from app.billing_accounts import new_payment_method
from app.billing_accounts import plan_is_limited


def test_new_account_doc_defaults_to_free_plan_and_no_payment_method():
    doc = new_account_doc(name="Acme Corp")
    assert doc["plan"] == "free"
    assert doc["status"] == "active"
    assert doc["payment_method"] is None
    assert doc["member_min_age_ms"] == DEFAULT_MEMBER_MIN_AGE_MS
    assert doc["deactivated_at"] is None


def test_new_member_doc_starts_pending_with_no_age_gate_stamped_yet():
    doc = new_member_doc(identity="alice", role="billing_admin", invited_by="bob")
    assert doc["identity"] == "alice"
    assert doc["status"] == "pending"
    assert doc["invite_expires_at"] - doc["invited_at"] == INVITE_TTL_MS
    # Age-gate fields are only stamped at accept() time, per api-v2.md.
    assert doc["added_at"] is None
    assert doc["eligible_at"] is None
    assert doc["min_age_ms"] is None


def _account(plan, with_card=True):
    return {
        "plan": plan,
        "payment_method": new_payment_method("pm_1", "visa", "4242") if with_card else None,
    }


@pytest.mark.parametrize("plan", PLANS)
def test_plan_is_limited_matches_the_limited_plans_set(plan):
    assert plan_is_limited(plan) is (plan in LIMITED_PLANS)


def test_unknown_or_missing_plan_is_treated_as_limited():
    # Fails closed - a typo'd or absent plan field must not hand out uncapped usage.
    assert plan_is_limited("enterprise") is True
    assert plan_is_limited(None) is True


def test_no_billing_account_is_free():
    assert effective_plan(None, None) == "free"
    assert effective_plan(None, _account("payg")) == "free"
    assert effective_plan("acct_1", None) == "free"


@pytest.mark.parametrize("plan", ["prepaid", "payg"])
def test_paid_plans_need_a_payment_method(plan):
    assert effective_plan("acct_1", _account(plan)) == plan
    # Detaching the card drops to free - for prepaid too, credit balance
    # notwithstanding. See api-v2.md's Plans section.
    assert effective_plan("acct_1", _account(plan, with_card=False)) == "free"


def test_house_plan_only_resolves_for_the_house_account():
    assert effective_plan(HOUSE_ACCOUNT_ID, _account("house", with_card=False)) == "house"
    # plan: "house" written onto any other account must not mint uncapped usage.
    assert effective_plan("acct_1", _account("house", with_card=False)) == "free"
    assert effective_plan("acct_1", _account("house")) == "free"


def test_house_account_resolves_without_a_payment_method_key_at_all():
    # The house document predates this API and wasn't built by
    # `new_account_doc`, so it may not carry every field one writes.
    assert effective_plan(HOUSE_ACCOUNT_ID, {"plan": "house"}) == "house"


def test_house_account_without_the_house_plan_gets_no_special_treatment():
    assert effective_plan(HOUSE_ACCOUNT_ID, _account("payg", with_card=False)) == "free"


def test_unknown_stored_plan_resolves_to_free():
    assert effective_plan("acct_1", _account("enterprise")) == "free"
    assert effective_plan("acct_1", {"payment_method": None}) == "free"


def test_new_payment_method_shape():
    pm = new_payment_method(stripe_payment_method_id="pm_123", brand="visa", last4="4242")
    assert pm["stripe_payment_method_id"] == "pm_123"
    assert pm["brand"] == "visa"
    assert pm["last4"] == "4242"
    assert "added_at" in pm

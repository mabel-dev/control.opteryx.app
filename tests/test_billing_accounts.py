"""Tests for app/billing_accounts.py's Firestore doc-shape helpers."""

from app.billing_accounts import DEFAULT_MEMBER_MIN_AGE_MS
from app.billing_accounts import INVITE_TTL_MS
from app.billing_accounts import new_account_doc
from app.billing_accounts import new_member_doc
from app.billing_accounts import new_payment_method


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


def test_new_payment_method_shape():
    pm = new_payment_method(stripe_payment_method_id="pm_123", brand="visa", last4="4242")
    assert pm["stripe_payment_method_id"] == "pm_123"
    assert pm["brand"] == "visa"
    assert pm["last4"] == "4242"
    assert "added_at" in pm

"""Tests for `app/routes/v1/members.py` (BILL-4).

`members.router` isn't wired into `app/routes/v1/__init__.py` yet - that
wiring is separate work landing in parallel alongside BILL-2/BILL-3's
routers (see the module docstring in `app/routes/v1/members.py`). So these
tests mount the router on a small, self-contained FastAPI app instead of
importing `app.main.service`, and fake out Firestore with `tests/fakes.py`
(the same shared in-memory double `test_accounts_endpoints.py` and
`test_payment_methods_endpoints.py` use).

The outbound call to register.opteryx (REG-2's `POST /invitations/email`)
is mocked via `unittest.mock` - no real network call is made.
"""

from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.billing_accounts import INVITE_TTL_MS
from app.routes.v1.members import router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

# The `type` authenticate.opteryx stamps on a `clients/{id}` record. Held as a
# constant rather than written inline, because a JSON type key set to this value
# is also how a GCP service-account key file opens - the secrets scanner reads
# that literal pair as one, wherever it appears.
SERVICE_ACCOUNT_TYPE = "service_account"

app = FastAPI()
app.include_router(router)

client = TestClient(app)


@pytest.fixture
def db(monkeypatch):
    fake = FakeFirestore()
    monkeypatch.setattr(
        "app.routes.v1.members._get_firestore_client", firestore_client_double(fake)
    )
    return fake


class _Bells:
    """`notifications.create` / `dismiss`, recorded. `fail` makes create raise."""

    def __init__(self):
        self.created = {}  # (identity, id) -> fields
        self.dismissed = []
        self.fail = False

    def create(self, identity, notification_id=None, **fields):
        if self.fail:
            raise RuntimeError("firestore unavailable")
        self.created.setdefault((identity, notification_id), fields)
        return {"id": notification_id}

    def dismiss(self, identity, notification_id):
        self.dismissed.append((identity, notification_id))
        return True


@pytest.fixture(autouse=True)
def bells(monkeypatch):
    fake = _Bells()
    monkeypatch.setattr("app.routes.v1.members.notifications.create", fake.create)
    monkeypatch.setattr("app.routes.v1.members.notifications.dismiss", fake.dismiss)
    return fake


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _seed_account(db, account_id="acct1", name="Acme Corp", member_min_age_ms=86_400_000):
    db.seed(
        f"billing_accounts/{account_id}",
        {
            "name": name,
            "status": "active",
            "plan": "free",
            "member_min_age_ms": member_min_age_ms,
            "payment_method": None,
        },
    )


def _seed_member(db, account_id, identity, role="billing_admin", status_="active", **overrides):
    doc = {
        "identity": identity,
        "role": role,
        "status": status_,
        "invited_by": "someone",
        "invited_at": 0,
        "invite_expires_at": 9_999_999_999_999,
        "min_age_ms": None,
        "added_at": None,
        "eligible_at": None,
    }
    doc.update(overrides)
    db.seed(f"billing_accounts/{account_id}/members/{identity}", doc)
    return doc


def _mock_register_response(status_code=202):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = "ok"
    return resp


# ---------------------------------------------------------------------------
# Invite (POST)
# ---------------------------------------------------------------------------


def test_invite_requires_billing_admin(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    as_identity("plain-member")

    r = client.post(
        "/v1/accounts/acct1/members",
        json={"identity": "newuser", "email": "new@example.com", "role": "member"},
        headers={"Authorization": "Bearer testtoken"},
    )
    assert r.status_code == 403


def test_invite_success_calls_register_and_creates_pending_doc(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    with patch("app.routes.v1.members.requests.post", return_value=_mock_register_response()) as mock_post:
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "newuser", "email": "new@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 201
    body = r.json()
    # identity (the Firestore doc key / what accept() matches against) and
    # email (what actually gets sent to register.opteryx) are deliberately
    # different values here - this fleet's identities are short usernames,
    # not email addresses, so conflating them broke every invite in
    # production (see P1 write-up this test guards against regressing).
    assert body["identity"] == "newuser"
    assert body["status"] == "pending"
    assert body["invite_expires_at"] - body["invited_at"] == INVITE_TTL_MS

    mock_post.assert_called_once()
    _, kwargs = mock_post.call_args
    assert kwargs["headers"]["Authorization"] == "Bearer abc123"
    assert kwargs["json"]["invitee_email"] == "new@example.com"
    assert kwargs["json"]["account_id"] == "acct1"
    assert kwargs["json"]["account_name"] == "Acme Corp"
    # The email's button: Billing, where the invite is shown with Accept and
    # Decline. Unset, register derived a page that does not exist.
    assert kwargs["json"]["accept_url"] == "https://opteryx.app/studio/billing.html"

    stored = db._store["billing_accounts/acct1/members/newuser"]
    assert stored["status"] == "pending"


def test_invite_requires_email_field(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    r = client.post(
        "/v1/accounts/acct1/members",
        json={"identity": "newuser", "email": "", "role": "member"},
        headers={"Authorization": "Bearer abc123"},
    )
    assert r.status_code == 400


def test_invite_rolls_back_pending_doc_when_send_fails(db, as_identity):
    """P1 fix: a failed send must not leave an orphaned pending doc occupying
    the invitee's exclusive membership slot for the rest of the 7-day TTL."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    with patch(
        "app.routes.v1.members.requests.post", return_value=_mock_register_response(status_code=500)
    ):
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "newuser", "email": "new@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 502
    assert "billing_accounts/acct1/members/newuser" not in db._store


def test_invite_blocked_by_existing_membership_elsewhere(db, as_identity):
    _seed_account(db, account_id="acct1")
    _seed_account(db, account_id="acct2")
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct2", "bob", role="member", status_="active")
    as_identity("admin1")

    with patch("app.routes.v1.members.requests.post", return_value=_mock_register_response()) as mock_post:
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "bob", "email": "bob@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 409
    mock_post.assert_not_called()


def test_invite_resets_clock_on_reinvite(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(
        db,
        "acct1",
        "pending-guy",
        role="member",
        status_="pending",
        invited_at=1,
        invite_expires_at=2,
    )
    as_identity("admin1")

    with patch("app.routes.v1.members.requests.post", return_value=_mock_register_response()):
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "pending-guy", "email": "pending-guy@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 201
    body = r.json()
    assert body["invite_expires_at"] - body["invited_at"] == INVITE_TTL_MS
    # Clock reset, not the stale 1/2 values from the original invite.
    assert body["invited_at"] > 1000


def test_invite_active_member_of_this_account_conflicts(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "already-active", role="member", status_="active")
    as_identity("admin1")

    with patch("app.routes.v1.members.requests.post", return_value=_mock_register_response()) as mock_post:
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "already-active", "email": "already-active@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )
    assert r.status_code == 409
    mock_post.assert_not_called()


def test_invite_failure_when_register_unreachable_surfaces_as_error(db, as_identity):
    import requests as requests_module

    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    with patch(
        "app.routes.v1.members.requests.post",
        side_effect=requests_module.exceptions.ConnectionError("boom"),
    ):
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "newuser", "email": "new@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 502


def test_invite_failure_when_register_returns_non_202(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    with patch(
        "app.routes.v1.members.requests.post", return_value=_mock_register_response(status_code=500)
    ):
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "newuser", "email": "new@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )

    assert r.status_code == 502


def test_invite_invalid_role_is_400(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    as_identity("admin1")

    r = client.post(
        "/v1/accounts/acct1/members",
        json={"identity": "newuser", "email": "new@example.com", "role": "owner"},
        headers={"Authorization": "Bearer abc123"},
    )
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Accept
# ---------------------------------------------------------------------------


def test_accept_requires_matching_identity(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "invitee", role="member", status_="pending")
    as_identity("someone-else")

    r = client.post("/v1/accounts/acct1/members/invitee/accept", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403


def test_accept_stamps_age_gate_fields_from_current_account_config(db, as_identity):
    _seed_account(db, member_min_age_ms=12345)
    _seed_member(db, "acct1", "invitee", role="member", status_="pending")
    # Every person has a recorded address; the domain lock refuses one without (DOM-7).
    db.seed("clients/invitee/identities/google", {"email": "invitee@example.org"})
    as_identity("invitee")

    r = client.post("/v1/accounts/acct1/members/invitee/accept", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "active"
    assert body["min_age_ms"] == 12345
    assert body["eligible_at"] == body["added_at"] + 12345


def test_accept_rejects_expired_invite(db, as_identity):
    _seed_account(db)
    _seed_member(
        db,
        "acct1",
        "invitee",
        role="member",
        status_="pending",
        invited_at=1,
        invite_expires_at=2,  # long past
    )
    as_identity("invitee")

    r = client.post("/v1/accounts/acct1/members/invitee/accept", headers={"Authorization": "Bearer t"})
    assert r.status_code == 410


def test_accept_missing_invite_is_404(db, as_identity):
    _seed_account(db)
    as_identity("nobody")

    r = client.post("/v1/accounts/acct1/members/nobody/accept", headers={"Authorization": "Bearer t"})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------


def test_list_filters_expired_pending_rows_and_deletes_them(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(
        db,
        "acct1",
        "expired-guy",
        role="member",
        status_="pending",
        invited_at=1,
        invite_expires_at=2,
    )
    _seed_member(
        db,
        "acct1",
        "still-pending",
        role="member",
        status_="pending",
        invited_at=1,
        invite_expires_at=9_999_999_999_999,
    )
    as_identity("admin1")

    r = client.get("/v1/accounts/acct1/members", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    identities = {m["identity"] for m in r.json()}
    assert identities == {"admin1", "still-pending"}

    # Lazily deleted from Firestore.
    assert "billing_accounts/acct1/members/expired-guy" not in db._store


def test_list_requires_active_membership(db, as_identity):
    """404, not 403 - a non-member shouldn't be able to tell "account exists
    but I'm not on it" apart from "account doesn't exist", matching
    accounts.py's `get_account`."""
    _seed_account(db)
    as_identity("outsider")

    r = client.get("/v1/accounts/acct1/members", headers={"Authorization": "Bearer t"})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Remove (DELETE)
# ---------------------------------------------------------------------------


def test_remove_requires_billing_admin_for_others(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    as_identity("plain-member")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403


def test_remove_self_is_allowed(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    as_identity("plain-member")

    r = client.delete("/v1/accounts/acct1/members/plain-member", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert "billing_accounts/acct1/members/plain-member" not in db._store


def test_remove_by_billing_admin_succeeds(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    as_identity("admin1")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200


def _seed_service_account(db, client_id, account_id="acct1", contact="victim", created_by=None):
    """A service account record, as authenticate.opteryx writes them.

    Same "(default)" database, `clients/{client_id}` - control.opteryx reads
    it directly rather than calling back over HTTP, which is the same
    arrangement authenticate.opteryx uses to read `billing_accounts`.
    """
    db.seed(
        f"clients/{client_id}",
        {
            "type": SERVICE_ACCOUNT_TYPE,
            "account_id": account_id,
            "created_by": created_by or contact,
            "contact": contact,
            "status": "active",
        },
    )


def test_remove_is_blocked_while_still_a_contact(db, as_identity):
    """A bot whose contact was removed keeps running, keeps billing, and belongs
    to nobody. Reassigning first is one edit on the service accounts page."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    _seed_service_account(db, "scanbot", contact="victim")
    as_identity("admin1")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})

    assert r.status_code == 409, r.text
    assert "scanbot" in r.json()["detail"]
    assert "billing_accounts/acct1/members/victim" in db._store


def test_remove_self_is_blocked_while_still_a_contact(db, as_identity):
    """Self-removal is the same hole, and the person leaving is the one who
    knows who should take over."""
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    _seed_service_account(db, "scanbot", contact="plain-member")
    as_identity("plain-member")

    r = client.delete(
        "/v1/accounts/acct1/members/plain-member", headers={"Authorization": "Bearer t"}
    )

    assert r.status_code == 409, r.text
    assert "billing_accounts/acct1/members/plain-member" in db._store


def test_remove_is_allowed_once_the_contact_is_reassigned(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    _seed_service_account(db, "scanbot", contact="admin1", created_by="victim")
    as_identity("admin1")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})

    # Still the creator of scanbot - that is an audit fact, not a
    # responsibility, and it must not keep them pinned to the account.
    assert r.status_code == 200, r.text
    assert "billing_accounts/acct1/members/victim" not in db._store


def test_a_contact_on_another_billing_account_does_not_block(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    _seed_service_account(db, "elsewhere", account_id="acct2", contact="victim")
    as_identity("admin1")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200, r.text


def test_a_human_client_record_does_not_block(db, as_identity):
    """`clients` holds humans too, and a human is not a service account."""
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "victim", role="member", status_="active")
    db.seed("clients/victim", {"account_id": "acct1", "contact": "victim", "status": "active"})
    as_identity("admin1")

    r = client.delete("/v1/accounts/acct1/members/victim", headers={"Authorization": "Bearer t"})

    assert r.status_code == 200, r.text


# ---------------------------------------------------------------------------
# Update role (PATCH)
# ---------------------------------------------------------------------------


def test_patch_role_requires_billing_admin(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "plain-member", role="member", status_="active")
    _seed_member(db, "acct1", "target", role="member", status_="active")
    as_identity("plain-member")

    r = client.patch(
        "/v1/accounts/acct1/members/target",
        json={"role": "billing_admin"},
        headers={"Authorization": "Bearer t"},
    )
    assert r.status_code == 403


def test_patch_role_by_billing_admin_succeeds(db, as_identity):
    _seed_account(db)
    _seed_member(db, "acct1", "admin1", role="billing_admin", status_="active")
    _seed_member(db, "acct1", "target", role="member", status_="active")
    as_identity("admin1")

    r = client.patch(
        "/v1/accounts/acct1/members/target",
        json={"role": "billing_admin"},
        headers={"Authorization": "Bearer t"},
    )
    assert r.status_code == 200
    assert r.json()["role"] == "billing_admin"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])



# ---------------------------------------------------------------------------
# The invitee's bell
# ---------------------------------------------------------------------------


def _invite(identity="newuser", role="member"):
    with patch("app.routes.v1.members.requests.post", return_value=_mock_register_response()):
        return client.post(
            "/v1/accounts/acct1/members",
            json={"identity": identity, "email": "new@example.com", "role": role},
            headers={"Authorization": "Bearer abc123"},
        )


def test_an_invite_notifies_the_invitee(db, as_identity, bells):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_identity("alice")

    doc = _invite().json()
    [(who, nid)] = bells.created
    fields = bells.created[(who, nid)]
    assert who == "newuser"
    assert nid == f"invite-acct1-{doc['invited_at']}"
    assert fields["kind"] == "billing.invited"
    assert fields["title"] == "You've been invited to Acme Corp"
    assert "alice invited you to join Acme Corp as a member" in fields["body"]
    assert fields["target"] == {"url": "/studio/billing.html"}
    assert fields["severity"] == "action"
    assert fields["expires_at"] == doc["invite_expires_at"]


def test_an_admin_invite_says_administrator(db, as_identity, bells):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_identity("alice")
    _invite(role="billing_admin")
    [fields] = bells.created.values()
    assert "as an administrator" in fields["body"]


def test_a_failed_notification_does_not_cost_the_invite(db, as_identity, bells):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_identity("alice")
    bells.fail = True

    assert _invite().status_code == 201
    assert db._store["billing_accounts/acct1/members/newuser"]["status"] == "pending"


def test_no_notification_when_the_email_fails(db, as_identity, bells):
    """The invite is rolled back, so there is nothing to be told about."""
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    as_identity("alice")
    with patch(
        "app.routes.v1.members.requests.post", return_value=_mock_register_response(status_code=500)
    ):
        r = client.post(
            "/v1/accounts/acct1/members",
            json={"identity": "newuser", "email": "new@example.com", "role": "member"},
            headers={"Authorization": "Bearer abc123"},
        )
    assert r.status_code == 502
    assert bells.created == {}


def test_accepting_dismisses_the_bell(db, as_identity, bells):
    _seed_account(db)
    _seed_member(db, "acct1", "invitee", role="member", status_="pending", invited_at=42)
    db.seed("clients/invitee/identities/google", {"email": "invitee@example.org"})
    as_identity("invitee")

    r = client.post("/v1/accounts/acct1/members/invitee/accept", headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert bells.dismissed == [("invitee", "invite-acct1-42")]


@pytest.mark.parametrize("caller", ["invitee", "alice"])
def test_declining_or_withdrawing_dismisses_the_bell(db, as_identity, bells, caller):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct1", "invitee", role="member", status_="pending", invited_at=42)
    as_identity(caller)

    assert client.delete("/v1/accounts/acct1/members/invitee").status_code == 200
    assert bells.dismissed == [("invitee", "invite-acct1-42")]


def test_removing_an_active_member_touches_no_bell(db, as_identity, bells):
    _seed_account(db)
    _seed_member(db, "acct1", "alice")
    _seed_member(db, "acct1", "bob", role="member")
    as_identity("alice")

    assert client.delete("/v1/accounts/acct1/members/bob").status_code == 200
    assert bells.dismissed == []

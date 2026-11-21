"""Tests for `app/routes/v1/notifications.py`.

The invariant worth defending here is that a feed is reachable only by the
principal it belongs to. There is no route that takes a client_id from the
caller on the read side, so the tests assert the *absence* of a way in: a
token for one subject sees that subject's feed and nothing else, whatever it
asks for.

The rest covers the states a bell can be in - unread counting, read, dismissed
- because those are what the Studio renders, and the mock that preceded this
kept them in localStorage where they were per-browser.
"""

from datetime import datetime
from datetime import timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.deps import require_bearer_token
from app.routes.v1.notifications import router as notifications_router

from tests.fakes import FakeFirestore
from tests.fakes import firestore_client_double

app = FastAPI()
app.include_router(notifications_router)

client = TestClient(app)

# Real-shaped client ids: the recipient field requires 4-64 chars starting with
# a letter, and a 3-character name silently turns every cross-account assertion
# below into a vacuous one.
ALICE = "alice_acct"
BOB = "bob_acct"


@pytest.fixture
def db(monkeypatch):
    """An in-memory Firestore standing in for the feed tree."""
    fake = FakeFirestore()

    # Patched at both call sites: `app.notifications` binds the helper at
    # import time, so patching `app.core` alone reaches nothing and the test
    # falls through to a real client.
    for module in ("app.core", "app.notifications"):
        monkeypatch.setattr(
            f"{module}._get_firestore_client", firestore_client_double(fake), raising=False
        )

    class _Query:
        DESCENDING = "DESCENDING"

    monkeypatch.setattr("google.cloud.firestore.Query", _Query, raising=False)
    return fake


@pytest.fixture(autouse=True)
def producer_secrets(monkeypatch):
    """Served by NAME, so a test can tell which secret a request matched."""
    values = {
        "notifications-producer-token": "producer-secret",
        "sudo-password": "legacy-admin-secret",
    }
    monkeypatch.setattr("app.auth.deps.get_secret_value", values.get)


@pytest.fixture
def as_identity():
    def _set(identity):
        app.dependency_overrides[require_bearer_token] = lambda: {"sub": identity}

    yield _set
    app.dependency_overrides.pop(require_bearer_token, None)


def _feed(db, client_id):
    """The raw documents in one principal's feed, keyed by notification id."""
    prefix = f"notifications/{client_id}/items/"
    return {
        path[len(prefix) :]: data for path, data in db._store.items() if path.startswith(prefix)
    }


def _create(client_id, token="producer-secret", **overrides):
    payload = {
        "client_id": client_id,
        "kind": "grant.added",
        "title": "Access granted",
        "body": "You were granted READ on the finance collection.",
    }
    payload.update(overrides)
    return client.post(
        "/v1/internal/notifications",
        json=payload,
        headers={"X-Admin-Token": token},
    )


# ---------------------------------------------------------------- document


def test_document_shape_defaults():
    from app import notifications

    doc = notifications.new_notification_doc(
        kind="grant.added", title="Access granted", now_ms=1_000
    )

    assert doc["read_at"] is None
    assert doc["dismissed_at"] is None
    # Reserved for the group fan-out the design defers; present and null now so
    # it never needs backfilling onto documents whose provenance is gone.
    assert doc["dedupe_key"] is None
    # A Timestamp, not epoch ms: Firestore's TTL policy ignores any other type.
    assert isinstance(doc["expires_at"], datetime)
    assert doc["expires_at"].tzinfo is not None
    assert doc["expires_at"].timestamp() * 1000 > doc["created_at"]


def test_document_rejects_unknown_severity():
    from app import notifications

    with pytest.raises(ValueError):
        notifications.new_notification_doc(kind="k", title="t", severity="loud")


def test_all_kinds_share_the_same_ttl():
    from app import notifications

    account = notifications.new_notification_doc(kind="account.created", title="t", now_ms=0)
    transient = notifications.new_notification_doc(kind="query.finished", title="t", now_ms=0)
    expected = datetime.fromtimestamp(notifications._TTL_MS / 1000, tz=timezone.utc)
    assert transient["expires_at"] == account["expires_at"] == expected


def test_explicit_expiry_in_ms_is_stored_as_a_timestamp():
    from app import notifications

    doc = notifications.new_notification_doc(kind="k", title="t", expires_at=5_000, now_ms=0)
    assert doc["expires_at"] == datetime.fromtimestamp(5, tz=timezone.utc)


# ------------------------------------------------------------------- write


def test_a_retried_create_does_not_add_a_second_bell(db):
    """The reason the idempotency key exists. Producers reach this route through
    Cloud Tasks, which retries any non-2xx - so a request that lands, writes, and
    loses its response is sent again with the same body."""
    first = _create(ALICE, id="a1b2c3d4e5f60718", title="Task rollup failed")
    second = _create(ALICE, id="a1b2c3d4e5f60718", title="Task rollup failed")

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["status"] == "created"
    assert second.json()["status"] == "duplicate"
    assert len(_feed(db, ALICE)) == 1


def test_a_retry_does_not_resurrect_a_notification_already_read(db):
    """A no-op, not an overwrite. Rewriting the document would clear `read_at`
    for a bell the reader had already dealt with between the two attempts -
    the same defect from the other end."""
    _create(ALICE, id="a1b2c3d4e5f60718")
    notification_id = next(iter(_feed(db, ALICE)))
    _feed(db, ALICE)[notification_id]["read_at"] = 12345

    _create(ALICE, id="a1b2c3d4e5f60718")

    assert _feed(db, ALICE)[notification_id]["read_at"] == 12345


def test_two_different_ids_are_two_notifications(db):
    _create(ALICE, id="a1b2c3d4e5f60718")
    _create(ALICE, id="ffffffffffffffff")

    assert len(_feed(db, ALICE)) == 2


def test_the_same_id_in_another_feed_is_a_different_notification(db):
    """The key identifies one document in ONE feed - the path is still the
    authorization model."""
    _create(ALICE, id="a1b2c3d4e5f60718")
    _create(BOB, id="a1b2c3d4e5f60718")

    assert len(_feed(db, ALICE)) == 1
    assert len(_feed(db, BOB)) == 1


def test_without_an_id_every_create_is_a_new_notification(db):
    """Unchanged behaviour for a producer that does not retry."""
    _create(ALICE)
    _create(ALICE)

    assert len(_feed(db, ALICE)) == 2


@pytest.mark.parametrize("bad", ["short", "has/slash", "..", "x" * 65, ""])
def test_a_malformed_idempotency_key_is_refused(db, bad):
    """Rejected rather than sanitised: an id this service quietly rewrote would
    no longer be the one the producer retries with."""
    assert _create(ALICE, id=bad).status_code == 422
    assert _feed(db, ALICE) == {}


def test_create_requires_admin_token(db):
    response = client.post(
        "/v1/internal/notifications",
        json={"client_id": ALICE, "kind": "grant.added", "title": "hi"},
    )
    assert response.status_code == 403
    assert _feed(db, ALICE) == {}


def test_create_refuses_a_wrong_token(db):
    assert _create(ALICE, token="not-a-secret").status_code == 403
    assert _feed(db, ALICE) == {}


def test_create_still_accepts_the_legacy_admin_secret_during_the_migration(db):
    """Until every producer has moved to `notifications-producer-token`
    (opteryx-infrastructure/docs/sec-02/notifications-token-runbook.md)."""
    assert _create(ALICE, token="legacy-admin-secret").status_code == 201
    assert len(_feed(db, ALICE)) == 1


def test_create_writes_into_the_named_feed(db):
    assert _create(ALICE).status_code == 201

    assert len(_feed(db, ALICE)) == 1
    assert _feed(db, BOB) == {}


def test_create_rejects_a_malformed_notification(db):
    response = _create(ALICE, severity="loud")
    assert response.status_code == 400
    assert _feed(db, ALICE) == {}


def test_create_rejects_a_malformed_recipient(db):
    response = _create("no")
    assert response.status_code == 422
    assert _feed(db, "no") == {}


# -------------------------------------------------------------------- read


def test_list_returns_own_feed_with_unread_count(db, as_identity):
    _create(ALICE, title="First")
    _create(ALICE, title="Second")
    _create(BOB, title="Not yours")

    as_identity(ALICE)
    response = client.get("/v1/notifications")

    assert response.status_code == 200
    body = response.json()
    assert body["unread"] == 2
    assert {n["title"] for n in body["notifications"]} == {"First", "Second"}


def test_list_cannot_be_pointed_at_another_account(db, as_identity):
    """The feed comes from the token, so a client_id in the query is inert."""
    _create(BOB, title="Bob's business")

    as_identity(ALICE)
    response = client.get("/v1/notifications", params={"client_id": BOB})

    assert response.status_code == 200
    assert response.json()["notifications"] == []


def test_list_requires_a_token(db):
    assert client.get("/v1/notifications").status_code == 401


def test_unread_counts_the_whole_feed_not_the_page(db, as_identity):
    for i in range(5):
        _create(ALICE, title=f"n{i}")

    as_identity(ALICE)
    response = client.get("/v1/notifications", params={"limit": 2})

    body = response.json()
    assert len(body["notifications"]) == 2
    assert body["unread"] == 5


# ------------------------------------------------------------- read state


def test_marking_read_clears_it_from_the_unread_count(db, as_identity):
    _create(ALICE)
    as_identity(ALICE)
    notification_id = client.get("/v1/notifications").json()["notifications"][0]["id"]

    assert client.post(f"/v1/notifications/{notification_id}/read").status_code == 200

    body = client.get("/v1/notifications").json()
    assert body["unread"] == 0
    # Read, not gone: it stays in the feed.
    assert len(body["notifications"]) == 1


def test_dismissing_removes_it_from_the_feed_but_keeps_the_document(db, as_identity):
    _create(ALICE)
    as_identity(ALICE)
    notification_id = client.get("/v1/notifications").json()["notifications"][0]["id"]

    client.post(f"/v1/notifications/{notification_id}/dismiss")

    assert client.get("/v1/notifications").json() == {"notifications": [], "unread": 0}
    # The document survives: group suppression, when it lands, needs the
    # decision to outlive the notification that prompted it.
    assert _feed(db, ALICE)[notification_id]["dismissed_at"] is not None


def test_cannot_mark_another_accounts_notification_read(db, as_identity):
    _create(BOB)
    notification_id = next(iter(_feed(db, BOB)))

    as_identity(ALICE)
    response = client.post(f"/v1/notifications/{notification_id}/read")

    assert response.status_code == 404
    assert _feed(db, BOB)[notification_id]["read_at"] is None


def test_read_all_marks_every_unread(db, as_identity):
    for i in range(3):
        _create(ALICE, title=f"n{i}")

    as_identity(ALICE)
    response = client.post("/v1/notifications/read-all")

    assert response.json()["updated"] == 3
    assert client.get("/v1/notifications").json()["unread"] == 0


def test_read_all_leaves_dismissed_alone(db, as_identity):
    _create(ALICE)
    as_identity(ALICE)
    notification_id = next(iter(_feed(db, ALICE)))
    client.post(f"/v1/notifications/{notification_id}/dismiss")

    assert client.post("/v1/notifications/read-all").json()["updated"] == 0
    assert _feed(db, ALICE)[notification_id]["read_at"] is None


# ------------------------------------------------------------------ paths


def test_feed_hangs_off_a_control_owned_root():
    """Not under authenticate.opteryx's `clients/{client_id}` tree.

    Two services writing into one document tree is the ownership split this
    move exists to undo, so the path is asserted rather than left to drift.
    """
    from app import notifications

    fake = FakeFirestore()
    ref = notifications.notification_ref(fake, ALICE, "abc")
    assert ref.path == f"notifications/{ALICE}/items/abc"


# ------------------------------------------------------------ OIDC, end to end


def test_a_producer_on_a_google_identity_token_can_write(db, monkeypatch):
    monkeypatch.setattr(
        "app.auth.deps.get_config",
        lambda key, default=None: {"NOTIFICATIONS_PRODUCER_SUBS": "111222333444555666777"}.get(
            key, default
        ),
    )
    monkeypatch.setattr(
        "app.auth.deps.verify_google_identity",
        lambda token, audience: {
            "sub": "111222333444555666777",
            "email": "p@x.iam.gserviceaccount.com",
        },
    )
    response = client.post(
        "/v1/internal/notifications",
        json={"client_id": ALICE, "kind": "grant.added", "title": "hi"},
        headers={"Authorization": "Bearer a-google-id-token"},
    )
    assert response.status_code == 201
    assert len(_feed(db, ALICE)) == 1


def test_a_google_identity_not_allow_listed_cannot_write(db, monkeypatch):
    monkeypatch.setattr(
        "app.auth.deps.get_config",
        lambda key, default=None: {"NOTIFICATIONS_PRODUCER_SUBS": "111222333444555666777"}.get(
            key, default
        ),
    )
    monkeypatch.setattr(
        "app.auth.deps.verify_google_identity",
        lambda token, audience: {"sub": "999", "email": "someone@gmail.com"},
    )
    response = client.post(
        "/v1/internal/notifications",
        json={"client_id": ALICE, "kind": "grant.added", "title": "hi"},
        headers={"Authorization": "Bearer a-google-id-token"},
    )
    assert response.status_code == 403
    assert _feed(db, ALICE) == {}


# ------------------------------------------------ target: Studio paths only (D5)


@pytest.mark.parametrize(
    "target",
    [
        {"url": "/studio/billing.html"},
        {"url": "/studio/permissions.html", "route": "permissions"},
        {"url": "/studio/manage-dataset.html?dataset=finance.ledger#history"},
        # The catalog's task bells: an object reference the Studio does not
        # navigate on. No `url`, nothing to check.
        {"kind": "task", "workspace": "acme", "collection": "ops", "object": "nightly"},
        None,
    ],
)
def test_a_studio_target_is_accepted(db, target):
    assert _create(ALICE, target=target).status_code == 201
    assert len(_feed(db, ALICE)) == 1


@pytest.mark.parametrize(
    "target",
    [
        {"url": "https://evil.example/login"},
        {"url": "http://control.opteryx.app/studio/billing.html"},
        {"url": "//evil.example/studio/billing.html"},
        {"url": "/\\evil.example/studio/"},
        {"url": "javascript:alert(document.cookie)"},
        {"url": "JaVaScRiPt:alert(1)"},
        {"url": "data:text/html,<script>alert(1)</script>"},
        {"url": "/studio/../login.html"},
        {"url": "/studio//evil.example"},
        {"url": "/studio/./billing.html"},
        {"url": "/docs/index.html"},
        {"url": "studio/billing.html"},
        {"url": "/studio/billing.html\nSet-Cookie: x=1"},
        {"url": '/studio/billing.html?next=https://evil.example"<'},
        {"url": "/studio/" + "a" * 600},
        {"url": 42},
        {"url": ["/studio/billing.html"]},
        {"url": "/studio/billing.html", "route": "../../evil"},
        {"url": "/studio/billing.html", "route": "javascript:alert(1)"},
        {"route": ""},
    ],
)
def test_a_target_that_leads_out_of_the_studio_is_refused(db, target):
    """D5: a producer can write any title and body, but its bell can only lead
    to a page of the Studio. The bell assigns `url` to `location.href`."""
    response = _create(ALICE, target=target)
    assert response.status_code == 400, response.text
    assert "target" in response.json()["detail"]
    assert _feed(db, ALICE) == {}


def test_in_process_producers_are_held_to_the_same_target_rule():
    """The rule lives in the document shape, so the Stripe webhook's in-process
    bells meet it too - and its own constant passes."""
    from app import notifications
    from app.routes.v1.stripe_webhook import BILLING_PAGE

    assert (
        notifications.new_notification_doc("billing.x", "t", target=BILLING_PAGE)["target"]
        == BILLING_PAGE
    )
    with pytest.raises(ValueError):
        notifications.new_notification_doc("billing.x", "t", target={"url": "https://evil.example"})

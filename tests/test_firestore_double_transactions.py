"""The Firestore double's write semantics: `create`, atomic commits, transactions.

`test_firestore_double_matches_the_real_client.py` pins the double's shape to
the real client's and runs the real `transactional` decorator over it. This
file pins what the double *does* with that shape - the guarantees a test of
production code is entitled to rely on, and the mistakes it must surface rather
than paper over.

The last test is the race domain-locking.md §4 exists to close, played out
against the double: two accounts verifying one domain at once. It is here, not
with the routes, because it is a property of the double that DOM-4's route
tests will lean on - that a lost race is observable at all.
"""

import types

import pytest
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import NotFound
from google.cloud import firestore
from google.cloud.firestore_v1 import ReadAfterWriteError

from tests.fakes import FakeFirestore


@pytest.fixture
def db():
    return FakeFirestore()


# ---------------------------------------------------------------------------
# Plain writes
# ---------------------------------------------------------------------------


def test_create_writes_a_document_that_does_not_exist(db):
    db.collection("d").document("x").create({"n": 1})
    assert db._store["d/x"] == {"n": 1}


def test_create_refuses_a_document_that_exists_and_leaves_it_alone(db):
    db.seed("d/x", {"n": 1})
    with pytest.raises(AlreadyExists):
        db.collection("d").document("x").create({"n": 2})
    assert db._store["d/x"] == {"n": 1}


def test_update_of_a_missing_document_raises_the_real_not_found(db):
    """Not `KeyError`, which is what this double used to raise: production code
    catching `NotFound` would have behaved differently under test."""
    with pytest.raises(NotFound):
        db.collection("d").document("missing").update({"n": 1})


@pytest.mark.parametrize(
    "rewrite",
    [
        pytest.param(lambda ref: ref.update({"n": 2, "nested": {"a": 2}}), id="update"),
        pytest.param(lambda ref: ref.set({"n": 2, "nested": {"a": 2}}, merge=True), id="merge-set"),
    ],
)
def test_a_snapshot_is_the_document_as_it_was_when_read(db, rewrite):
    """Inside a transaction, a snapshot that followed later writes would show the
    function a state it never read - the bug conflict detection exists to catch,
    hidden by the double instead."""
    db.seed("d/x", {"n": 1, "nested": {"a": 1}})
    ref = db.collection("d").document("x")
    snap = ref.get()
    rewrite(ref)
    assert snap.to_dict() == {"n": 1, "nested": {"a": 1}}


def test_editing_what_a_snapshot_returns_edits_neither_it_nor_the_store(db):
    """A route that reads a document, tweaks a nested map in the dict it got
    back, and never writes it, has changed nothing - in production. A double
    that handed out the store's own objects would let that tweak land, and a
    test would see a write the route never made."""
    db.seed("d/x", {"nested": {"a": 1}})
    snap = db.collection("d").document("x").get()

    snap.to_dict()["nested"]["a"] = 99
    snap.get("nested")["a"] = 98

    assert db._store["d/x"] == {"nested": {"a": 1}}
    assert snap.to_dict() == {"nested": {"a": 1}}


def test_stored_data_does_not_alias_the_callers_dict(db):
    data = {"nested": {"a": 1}}
    db.collection("d").document("x").set(data)
    data["nested"]["a"] = 99
    assert db._store["d/x"] == {"nested": {"a": 1}}


# ---------------------------------------------------------------------------
# Batches
# ---------------------------------------------------------------------------


def test_a_batch_writes_nothing_until_committed(db):
    batch = db.batch()
    batch.create(db.collection("d").document("x"), {"n": 1})
    assert "d/x" not in db._store
    batch.commit()
    assert db._store["d/x"] == {"n": 1}


def test_a_batch_that_fails_part_way_writes_nothing(db):
    """The guarantee batches exist for. Applying writes one at a time would
    leave `d/a` written and every test of this guarantee passing for the wrong
    reason."""
    db.seed("d/b", {"n": 0})
    batch = db.batch()
    batch.set(db.collection("d").document("a"), {"n": 1})
    batch.create(db.collection("d").document("b"), {"n": 1})  # exists: fails

    with pytest.raises(AlreadyExists):
        batch.commit()
    assert "d/a" not in db._store
    assert db._store["d/b"] == {"n": 0}


def test_later_writes_in_one_commit_see_earlier_ones(db):
    db.seed("d/x", {"n": 0})
    batch = db.batch()
    batch.delete(db.collection("d").document("x"))
    batch.create(db.collection("d").document("x"), {"n": 1})
    batch.commit()
    assert db._store["d/x"] == {"n": 1}


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------


def _begun(db, **kwargs):
    """A transaction in progress, for tests that drive it by hand rather than
    through the decorator."""
    transaction = db.transaction(**kwargs)
    transaction._begin()
    return transaction


def test_transaction_writes_are_invisible_until_commit(db):
    transaction = _begun(db)
    transaction.set(db.collection("d").document("x"), {"n": 1})
    assert "d/x" not in db._store
    transaction._commit()
    assert db._store["d/x"] == {"n": 1}


def test_transaction_get_is_lazy_like_the_real_one(db):
    """`transaction.get(ref)` returns a generator, not a snapshot. Code that
    treats it as a snapshot must fail under test, because it fails in
    production."""
    db.seed("d/x", {"n": 1})
    transaction = _begun(db)
    result = transaction.get(db.collection("d").document("x"))

    assert isinstance(result, types.GeneratorType)
    with pytest.raises(AttributeError):
        _ = result.exists
    assert next(result).to_dict() == {"n": 1}


def test_an_unconsumed_transaction_get_reads_nothing(db):
    """The flip side of laziness: a read never iterated was never made, so a
    change to that document does not conflict. True of the real client, and
    exactly the kind of bug the double should reproduce rather than hide."""
    db.seed("d/x", {"n": 1})
    transaction = _begun(db)
    transaction.get(db.collection("d").document("x"))  # never iterated
    db.interleave(lambda: db.collection("d").document("x").update({"n": 2}))
    transaction.set(db.collection("d").document("y"), {"n": 1})
    transaction._commit()  # no Aborted: nothing was read
    assert db._store["d/y"] == {"n": 1}


def test_reading_after_writing_raises_the_real_error(db):
    transaction = _begun(db)
    transaction.set(db.collection("d").document("x"), {"n": 1})
    with pytest.raises(ReadAfterWriteError):
        db.collection("d").document("y").get(transaction=transaction)


def test_a_create_conflict_fails_the_whole_commit(db):
    db.seed("d/taken", {"owner": "someone"})
    transaction = _begun(db)
    transaction.set(db.collection("d").document("other"), {"n": 1})
    transaction.create(db.collection("d").document("taken"), {"owner": "me"})

    with pytest.raises(AlreadyExists):
        transaction._commit()
    assert "d/other" not in db._store
    assert db._store["d/taken"] == {"owner": "someone"}


def test_a_read_only_transaction_refuses_writes(db):
    transaction = _begun(db, read_only=True)
    with pytest.raises(ValueError):
        transaction.set(db.collection("d").document("x"), {"n": 1})


def test_reading_outside_a_transaction_in_progress_is_refused(db):
    with pytest.raises(ValueError):
        db.collection("d").document("x").get(transaction=db.transaction())


@pytest.mark.parametrize(
    "attempt",
    [
        pytest.param(
            lambda db, t: t.get(db.collection("d").where("n", "==", 1)), id="query-via-get"
        ),
        pytest.param(
            lambda db, t: db.collection("d").where("n", "==", 1).stream(transaction=t),
            id="query-via-stream",
        ),
        pytest.param(
            lambda db, t: t.update(db.collection("d").document("x"), {"n": 1}, option=object()),
            id="write-precondition",
        ),
        pytest.param(
            lambda db, t: t.set(db.collection("d").document("x"), {"n": 1}, merge=["n"]),
            id="field-list-merge",
        ),
    ],
)
def test_what_the_double_does_not_emulate_it_refuses_to_fake(db, attempt):
    """Silently doing something approximately right would let a test pass that
    production fails. Refusing points at the gap instead."""
    with pytest.raises(NotImplementedError):
        attempt(db, _begun(db))


def test_a_reference_from_another_database_is_refused(db):
    other = FakeFirestore()
    transaction = _begun(db)
    with pytest.raises(ValueError):
        transaction.set(other.collection("d").document("x"), {"n": 1})


# ---------------------------------------------------------------------------
# The race domain-locking.md §4 has to close
# ---------------------------------------------------------------------------


@firestore.transactional
def _register_domain(transaction, db, domain, account_id):
    """§4's verification step, reduced to the part that races: claim the
    registry document for `domain` unless another account already holds it.

    Not production code - DOM-4 writes that. A sketch of its shape, so this
    test can show the double makes the race observable before DOM-4 relies on
    it doing so.
    """
    ref = db.collection("verified_domains").document(domain)
    snap = ref.get(transaction=transaction)
    if snap.exists and snap.to_dict()["account_id"] != account_id:
        return snap.to_dict()["account_id"]
    transaction.set(ref, {"account_id": account_id, "domain": domain})
    return account_id


def test_two_accounts_verifying_one_domain_at_once_produce_exactly_one_holder(db):
    """acct-b's whole verification lands between acct-a's read (domain free) and
    acct-a's commit. Without conflict detection acct-a would overwrite acct-b
    and both would believe they hold the domain - the §4 failure. With it,
    acct-a's commit aborts, its function re-runs, sees acct-b, and stands down.
    """
    db.interleave(lambda: _register_domain(db.transaction(), db, "customer.com", "acct-b"))

    holder_seen_by_a = _register_domain(db.transaction(), db, "customer.com", "acct-a")

    assert holder_seen_by_a == "acct-b"
    assert db._store["verified_domains/customer.com"]["account_id"] == "acct-b"
    # acct-a's first attempt, acct-b's, and acct-a's retry.
    assert db.transaction_attempts == 3


def test_without_a_competitor_the_first_verification_simply_wins(db):
    assert _register_domain(db.transaction(), db, "customer.com", "acct-a") == "acct-a"
    assert _register_domain(db.transaction(), db, "customer.com", "acct-b") == "acct-a"
    assert db._store["verified_domains/customer.com"]["account_id"] == "acct-a"

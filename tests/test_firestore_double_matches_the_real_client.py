"""The Firestore test double must keep the real client factory's signature.

This is the guard for a failure that has already happened: every `db` fixture
stubbed `app.core._get_firestore_client` with a zero-argument `lambda: fake`,
the real function takes `database`, and when callers started passing it the
`TypeError` surfaced as a bare 500. That took out 101 tests across six files
and read as six unrelated failures - including, with some irony, the two tests
whose whole job is to assert a route reports a real status rather than a bare
500.

A signature test rather than another round of fixing call sites: the doubles
now come from one factory, and this pins that factory to the thing it stands
in for, so the next argument added to the real function fails HERE - loudly,
in one place - instead of as a bare 500 in a hundred unrelated assertions.
"""

import inspect
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from google.api_core.exceptions import Aborted
from google.cloud import firestore
from google.cloud.firestore_v1.base_batch import BaseBatch
from google.cloud.firestore_v1.batch import WriteBatch
from google.cloud.firestore_v1.client import Client
from google.cloud.firestore_v1.document import DocumentReference
from google.cloud.firestore_v1.query import Query
from google.cloud.firestore_v1.transaction import Transaction

from app.core import _get_firestore_client
from tests.fakes import FakeDocumentRef
from tests.fakes import FakeFirestore
from tests.fakes import FakeQuery
from tests.fakes import FakeTransaction
from tests.fakes import FakeWriteBatch
from tests.fakes import firestore_client_double


def test_the_double_accepts_every_call_the_real_client_factory_does():
    real = inspect.signature(_get_firestore_client)
    double = inspect.signature(firestore_client_double(FakeFirestore()))
    assert list(double.parameters) == list(real.parameters), (
        "the double must take the real factory's parameters, or a route that "
        "passes one gets a TypeError surfaced as a bare 500"
    )
    for name, real_param in real.parameters.items():
        assert double.parameters[name].default == real_param.default, (
            f"'{name}' must default the way the real factory defaults it"
        )


def test_the_double_is_callable_the_way_production_calls_it():
    """Both spellings are in use: `database=` in the accounts/members routes,
    positional in `app.workspaces`. Neither may raise."""
    fake = FakeFirestore()
    double = firestore_client_double(fake)

    assert double() is fake
    assert double("catalogs") is fake
    assert double(database="accounts") is fake
    # What was asked for is recorded, so a test can assert which database a
    # route opened rather than taking it on trust.
    assert double.requested_databases == ["(default)", "catalogs", "accounts"]


def test_a_double_can_tell_two_databases_apart():
    """Some routes legitimately open more than one. `by_database` is how a
    test holds them apart instead of handing the same store to both."""
    accounts = FakeFirestore()
    catalogs = FakeFirestore()
    double = firestore_client_double(None, by_database={"(default)": accounts, "catalogs": catalogs})

    assert double() is accounts
    assert double("catalogs") is catalogs


def test_no_test_stubs_the_client_factory_with_a_zero_argument_lambda():
    """The signature test above pins the FACTORY; this pins the CALL SITES.

    Between them they close the hole: one stops the factory drifting from the
    real function, the other stops a fixture hand-rolling a stub that drifts
    again. A source scan rather than a runtime check because a stub only
    misbehaves once a route passes the argument - which is exactly the delay
    that let this reach 101 tests before anyone saw it.
    """
    import pathlib
    import re

    # `monkeypatch.setattr(..., "_get_firestore_client", <stub>)` - capture what
    # the stub is, wherever the target is spelled (module object, f-string, or
    # a dotted path).
    pattern = re.compile(r"_get_firestore_client\"?,\s*(lambda[^:]*:)")
    offenders = []
    for path in sorted(pathlib.Path(__file__).parent.glob("test_*.py")):
        if path.name == pathlib.Path(__file__).name:
            continue
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            for stub in pattern.findall(line):
                # `lambda:` with nothing before the colon takes no arguments,
                # so a route passing `database` gets a TypeError.
                if stub.strip() == "lambda:":
                    offenders.append(f"{path.name}:{number}")

    assert not offenders, (
        "these stub _get_firestore_client with a zero-argument lambda, which "
        "raises TypeError as soon as a route passes `database` (and surfaces "
        "as a bare 500): " + ", ".join(offenders) + ". Use "
        "tests.fakes.firestore_client_double instead."
    )


# ---------------------------------------------------------------------------
# The double's own methods, against the real client's
# ---------------------------------------------------------------------------
#
# The factory above is one seam between production code and the double; the
# methods a route calls on what the factory returns are the rest of it. Same
# rule: anything production may pass, the double must accept, with the same
# meaning for a default - or the first route to pass it fails as a TypeError
# far from here.

SIGNATURE_PAIRS = [
    (FakeFirestore.transaction, Client.transaction),
    (FakeDocumentRef.get, DocumentReference.get),
    (FakeDocumentRef.create, DocumentReference.create),
    (FakeDocumentRef.set, DocumentReference.set),
    (FakeDocumentRef.update, DocumentReference.update),
    (FakeDocumentRef.delete, DocumentReference.delete),
    (FakeQuery.stream, Query.stream),
    (FakeWriteBatch.create, BaseBatch.create),
    (FakeWriteBatch.set, BaseBatch.set),
    (FakeWriteBatch.update, BaseBatch.update),
    (FakeWriteBatch.delete, BaseBatch.delete),
    (FakeWriteBatch.commit, WriteBatch.commit),
    (FakeTransaction.get, Transaction.get),
    (FakeTransaction.get_all, Transaction.get_all),
    (FakeTransaction.create, Transaction.create),
    (FakeTransaction.set, Transaction.set),
    (FakeTransaction.update, Transaction.update),
    (FakeTransaction.delete, Transaction.delete),
]


@pytest.mark.parametrize(
    "fake,real", SIGNATURE_PAIRS, ids=[f.__qualname__ for f, _ in SIGNATURE_PAIRS]
)
def test_the_double_accepts_every_call_the_real_method_does(fake, real):
    """Positional parameters in the same order with the same defaults (so a
    positional call lands in the same slot), and every keyword-only parameter
    accepted - by name, or by a `**kwargs` the double then decides about."""
    real_params = [p for p in inspect.signature(real).parameters.values() if p.name != "self"]
    fake_sig = inspect.signature(fake)
    fake_params = [p for p in fake_sig.parameters.values() if p.name != "self"]

    positional = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    real_pos = [(p.name, p.default) for p in real_params if p.kind in positional]
    fake_pos = [(p.name, p.default) for p in fake_params if p.kind in positional]
    assert fake_pos == real_pos, (
        f"{fake.__qualname__} positional parameters drifted from the real one"
    )

    takes_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in fake_params)
    for p in real_params:
        if p.kind is inspect.Parameter.KEYWORD_ONLY:
            assert takes_kwargs or p.name in fake_sig.parameters, (
                f"{fake.__qualname__} does not accept the real keyword {p.name!r}"
            )


# ---------------------------------------------------------------------------
# The REAL `transactional` decorator, driving the double
# ---------------------------------------------------------------------------
#
# `FakeTransaction` implements the private members the real decorator runs its
# retry loop through, so that production code can use the decorator unchanged.
# These run that real loop end to end. If a library upgrade makes it touch
# anything the double lacks, they fail here with an AttributeError that names
# it - which is the warning this file exists to give.


def test_the_real_decorator_commits_through_the_double():
    db = FakeFirestore()
    ref = db.collection("things").document("one")

    @firestore.transactional
    def write(transaction):
        assert not ref.get(transaction=transaction).exists
        transaction.set(ref, {"n": 1})
        return "done"

    assert write(db.transaction()) == "done"
    assert db._store["things/one"] == {"n": 1}
    assert db.transaction_attempts == 1


def test_the_real_decorator_reruns_the_function_after_contention():
    db = FakeFirestore()
    ref = db.collection("counters").document("c")
    db.seed("counters/c", {"n": 0})
    seen = []

    @firestore.transactional
    def increment(transaction):
        n = ref.get(transaction=transaction).to_dict()["n"]
        seen.append(n)
        transaction.update(ref, {"n": n + 1})

    db.interleave(lambda: ref.update({"n": 10}))
    increment(db.transaction())

    assert seen == [0, 10], "the retry must re-read, not reuse the stale value"
    assert db._store["counters/c"] == {"n": 11}
    assert db.transaction_attempts == 2


def test_the_real_decorator_gives_up_after_max_attempts_and_writes_nothing():
    db = FakeFirestore()
    ref = db.collection("counters").document("c")
    db.seed("counters/c", {"n": 0})
    transaction = db.transaction(max_attempts=3)

    @firestore.transactional
    def increment(txn):
        n = ref.get(transaction=txn).to_dict()["n"]
        # Every attempt meets a fresh competing write, so none can commit.
        db.interleave(lambda: ref.update({"n": n + 100}))
        txn.update(ref, {"n": n + 1})

    with pytest.raises(ValueError) as raised:
        increment(transaction)

    assert isinstance(raised.value.__cause__, Aborted)
    assert db.transaction_attempts == 3
    assert not transaction.in_progress, "the decorator rolls back; the double must let it"
    assert db._store["counters/c"]["n"] == 300, "only the competing writes landed"


def test_an_exception_in_the_function_propagates_and_writes_nothing():
    db = FakeFirestore()
    ref = db.collection("things").document("one")
    transaction = db.transaction()

    @firestore.transactional
    def fail(txn):
        txn.set(ref, {"n": 1})
        raise RuntimeError("changed my mind")

    with pytest.raises(RuntimeError, match="changed my mind"):
        fail(transaction)
    assert "things/one" not in db._store
    assert not transaction.in_progress
    assert db.transaction_attempts == 1, "an application error is not contention; no retry"


if __name__ == "__main__":  # pragma: no cover
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))

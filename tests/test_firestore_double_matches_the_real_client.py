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

from app.core import _get_firestore_client
from tests.fakes import FakeFirestore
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


if __name__ == "__main__":  # pragma: no cover
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))

"""Tests for `app/postgres_flavour.py` - which engine answered a postgres binding.

`kind` names the CONNECTOR, and a dozen products speak the PostgreSQL wire
protocol well enough to be bound as `postgres`. `SELECT version()` is the only
thing that distinguishes them, and each identifies itself differently inside
that one string - which is what these pin.
"""

from app.postgres_flavour import POSTGRESQL
from app.postgres_flavour import identify
from app.postgres_flavour import label_for
from app.postgres_flavour import read_server_identity


def test_cockroach_names_itself_first():
    result = identify("CockroachDB CCL v23.1.11 (x86_64-pc-linux-gnu, built 2023/11/13)")
    assert result.flavour == "cockroachdb"
    assert result.label == "CockroachDB"


def test_yugabyte_is_found_in_a_version_fragment():
    """The case that shapes this module. Yugabyte answers with PostgreSQL's own
    string and names itself only inside the version - so a search for the
    product name finds nothing, and "-YB-" is the signature."""
    result = identify("PostgreSQL 11.2-YB-2.18.1.0-b0 on x86_64-pc-linux-gnu")
    assert result.flavour == "yugabytedb"
    assert result.label == "YugabyteDB"


def test_greenplum_and_redshift_are_found_beside_postgresql():
    """Both report a PostgreSQL version and add themselves to it, so "postgresql"
    being present says nothing about which engine this is."""
    assert (
        identify(
            "PostgreSQL 9.4.26 (Greenplum Database 6.19.0 build commit:abc)"
        ).flavour
        == "greenplum"
    )
    assert (
        identify(
            "PostgreSQL 8.0.2 on i686-pc-linux-gnu, compiled by GCC 3.4.2, Redshift 1.0.12345"
        ).flavour
        == "redshift"
    )


def test_real_postgresql_is_postgresql():
    result = identify("PostgreSQL 15.4 on x86_64-pc-linux-gnu, compiled by gcc 12.2.0")
    assert result.flavour == POSTGRESQL
    assert result.label == "PostgreSQL"


def test_an_unrecognised_server_is_postgresql_rather_than_a_guess():
    """The fallback is what the connector already assumed, so being wrong here
    changes nothing about what happens next."""
    assert identify("SomeNewFork 1.0 on x86_64").flavour == POSTGRESQL


def test_nothing_at_all_is_postgresql_with_no_version():
    for answer in ("", "   ", None):
        result = identify(answer)
        assert result.flavour == POSTGRESQL
        assert result.version is None


def test_the_version_string_is_bounded():
    """A server controls this string and a UI renders it."""
    assert len(identify("CockroachDB " + "x" * 5000).version) == 200


def test_label_for_passes_through_a_name_it_does_not_know():
    """A binding written by a NEWER control carries a flavour this deployment
    has never heard of. Showing the name it was given beats relabelling a
    CockroachDB workspace "PostgreSQL"."""
    assert label_for("cockroachdb") == "CockroachDB"
    assert label_for(None) == "PostgreSQL"
    assert label_for("somethingnew") == "somethingnew"


def test_reading_the_server_swallows_its_own_failure():
    """A side question asked alongside work the caller came to do. A server that
    refuses `version()` has still answered everything else."""

    def _raises(connection, sql, params):
        raise RuntimeError("function version() does not exist")

    assert read_server_identity(_raises, {}).flavour == POSTGRESQL

    assert read_server_identity(lambda *a: [], {}).flavour == POSTGRESQL
    assert read_server_identity(lambda *a: [[]], {}).flavour == POSTGRESQL


def test_reading_the_server_classifies_what_it_gets():
    rows = [["CockroachDB CCL v23.1.11"]]
    assert read_server_identity(lambda *a: rows, {}).flavour == "cockroachdb"
